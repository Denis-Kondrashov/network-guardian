use super::{
    command::Commands, readback, Binding, Context, DisposableGuest, Driver, Failure, Group,
    Operation, Readback, Result, Work,
};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    process::Child,
};

const IP: &str = "/usr/bin/ip";
const ENTER: &str = "/usr/bin/nsenter";
const NFT: &str = "/usr/sbin/nft";

pub(super) struct System {
    guest: DisposableGuest,
    resume: Option<Binding>,
    // Physical handles only. ResourceInventory owns the logical lifecycle.
    held: BTreeMap<Group, Lease>,
    pending: RefCell<Option<Child>>,
}

struct Lease {
    file: File,
    pin: File,
    name: String,
    token: String,
    resumed: bool,
    inspected: bool,
}

impl System {
    pub fn new(guest: DisposableGuest, resume: Option<Binding>) -> Self {
        Self {
            guest,
            resume,
            held: BTreeMap::new(),
            pending: RefCell::default(),
        }
    }
}

fn key(run: &str, work: Work) -> Result<String> {
    let b = work.binding.ok_or(Failure::Unverified)?;
    let Group::Tree(root) = b.group else {
        return Err(Failure::Unverified);
    };
    Ok(format!(
        "ngg-{run}-{:x}-{:x}-{:x}-{:x}-{:x}-{:x}",
        work.instance.route.0 as u32,
        work.instance.generation,
        root.pid,
        root.launch,
        root.generation,
        b.generation
    ))
}
fn identity(file: &File) -> Result<(u64, u64)> {
    let m = file.metadata()?;
    Ok((m.dev(), m.ino()))
}
fn pin(name: &str) -> Result<File> {
    let path = format!("/run/netns/{name}");
    let m = fs::symlink_metadata(&path)?;
    let parent = fs::metadata("/proc/self/ns/net")?;
    if !m.is_file() || m.dev() != parent.dev() || m.ino() == parent.ino() {
        return Err(Failure::Conflict);
    }
    let file = File::open(path)?;
    if identity(&file)? != (m.dev(), m.ino()) {
        return Err(Failure::Conflict);
    }
    Ok(file)
}

fn receipt_name(name: &str) -> String {
    format!("/run/{name}.owner")
}
fn receipt(guest: &DisposableGuest, name: &str, pin: &File, token: &str) -> Result<String> {
    let (dev, ino) = identity(pin)?;
    Ok(format!(
        "v1 {} {} {name} {dev} {ino} {token}\n",
        guest.id, guest.boot
    ))
}

impl Lease {
    fn acquire(cmd: &Commands<'_>, name: String, resume: bool, obs: &mut Readback) -> Result<Self> {
        cmd.check()?;
        let path = receipt_name(&name);
        if resume {
            let m = fs::symlink_metadata(&path)?;
            if !m.is_file()
                || m.uid() != 0
                || m.nlink() != 1
                || m.mode() & 0o777 != 0o600
                || m.len() > 1024
            {
                return Err(Failure::Conflict);
            }
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(!resume)
            .mode(0o600)
            .open(&path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    Failure::Conflict
                } else {
                    e.into()
                }
            })?;
        file.try_lock().map_err(|_| Failure::Busy)?;
        let token;
        let handle;
        if resume {
            let mut raw = String::new();
            (&file).take(1025).read_to_string(&mut raw)?;
            handle = pin(&name)?;
            token = raw
                .split_whitespace()
                .last()
                .ok_or(Failure::Unverified)?
                .to_owned();
            if token.len() != 32
                || !token.bytes().all(|b| b.is_ascii_hexdigit())
                || raw != receipt(cmd.guest, &name, &handle, &token)?
            {
                return Err(Failure::Conflict);
            }
        } else {
            token = fs::read_to_string("/proc/sys/kernel/random/uuid")?
                .trim()
                .replace('-', "");
            if token.len() != 32 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Failure::Unverified);
            }
            // Exclusive create only. Never attach to a pre-existing name.
            if Path::new(&format!("/run/netns/{name}")).try_exists()? {
                let m = fs::symlink_metadata(&path)?;
                if identity(&file)? == (m.dev(), m.ino()) {
                    fs::remove_file(&path)?;
                }
                return Err(Failure::Conflict);
            }
            cmd.run(IP, &["netns", "add", &name])?;
            handle = pin(&name)?;
            obs.named = Some(true);
            obs.identity = Some(identity(&handle)?);
            obs.verified_owner = true;
            file.write_all(receipt(cmd.guest, &name, &handle, &token)?.as_bytes())?;
            file.sync_data()?;
        }
        Ok(Self {
            file,
            pin: handle,
            name,
            token,
            resumed: resume,
            inspected: false,
        })
    }
    fn verify(&self) -> Result<()> {
        let m = fs::symlink_metadata(receipt_name(&self.name))?;
        if !m.is_file()
            || m.uid() != 0
            || m.nlink() != 1
            || m.mode() & 0o777 != 0o600
            || identity(&self.file)? != (m.dev(), m.ino())
            || identity(&pin(&self.name)?)? != identity(&self.pin)?
        {
            return Err(Failure::Conflict);
        }
        Ok(())
    }

    // Pin the exact namespace even if the externally visible name changes.
    fn inside(&self, cmd: &Commands<'_>, args: &[&str]) -> Result<String> {
        self.verify()?;
        let target = format!(
            "--net=/proc/{}/fd/{}",
            std::process::id(),
            self.pin.as_raw_fd()
        );
        let mut full = vec![target.as_str(), "--"];
        full.extend_from_slice(args);
        cmd.run(ENTER, &full)
    }
    fn install(&self, cmd: &Commands<'_>) -> Result<()> {
        let batch = format!(
            r#"create table inet ng_guard {{ comment "{}"; }};
create chain inet ng_guard egress {{ type filter hook output priority 0; policy drop; }};
add rule inet ng_guard egress meta l4proto tcp counter drop;
add rule inet ng_guard egress meta l4proto udp counter drop"#,
            self.token
        );
        self.inside(cmd, &[NFT, &batch])?;
        self.inside(cmd, &[IP, "link", "set", "lo", "up"])?;
        Ok(())
    }

    fn inspect(&self, cmd: &Commands<'_>, obs: &mut Readback) -> Result<()> {
        self.verify()?;
        obs.named = Some(true);
        obs.identity = Some(identity(&self.pin)?);
        obs.resumed = self.resumed;
        obs.verified_owner = !self.resumed;
        let rules = self.inside(cmd, &[NFT, "-j", "list", "ruleset"])?;
        let (tcp, udp) =
            readback::policy(&rules, &self.token).inspect_err(|_| obs.policy = Some(false))?;
        obs.verified_owner = true;
        obs.policy = Some(true);
        obs.tcp_drops = Some(tcp);
        obs.udp_drops = Some(udp);
        let links = self.inside(cmd, &[IP, "-j", "-d", "link", "show"])?;
        let routes = |af: &str| self.inside(cmd, &[IP, "-j", af, "route", "show", "table", "all"]);
        obs.loopback_only = Some(readback::network(&links, [&routes("-4")?, &routes("-6")?])?);
        self.verify()
    }

    fn detach(&self, cmd: &Commands<'_>, obs: &mut Readback) -> Result<()> {
        if !self.inspected
            || obs.loopback_only != Some(true)
            || !cmd
                .run(IP, &["netns", "pids", &self.name])?
                .trim()
                .is_empty()
        {
            return Err(Failure::Busy);
        }
        self.verify()?;
        // Never flush nftables. Any surviving reference keeps the barrier.
        let reply = cmd.run(IP, &["netns", "delete", &self.name]);
        obs.named = None;
        cmd.check()?;
        let path = format!("/run/netns/{}", self.name);
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                obs.named = Some(false);
                obs.policy = None;
                let path = receipt_name(&self.name);
                let m = fs::symlink_metadata(&path)?;
                if identity(&self.file)? != (m.dev(), m.ino()) {
                    return Err(Failure::Conflict);
                }
                fs::remove_file(path)?;
            }
            Ok(_) => {
                obs.named = Some(true);
                return Err(Failure::Busy);
            }
            Err(e) => return Err(e.into()),
        }
        reply.map(|_| ())
    }
}

impl Driver for System {
    fn perform(&mut self, work: Work, ctx: &Context<'_>, obs: &mut Readback) -> Result<()> {
        let cmd = Commands::new(&self.guest, ctx, &self.pending);
        let binding = work.binding.ok_or(Failure::Unverified)?;
        let name = key(&self.guest.run, work)?;
        obs.namespace = Some(name.clone());
        let resume = self.resume == Some(binding);
        let mut effect = Ok(());
        if let std::collections::btree_map::Entry::Vacant(entry) = self.held.entry(binding.group) {
            match (work.operation, resume) {
                (Operation::Guard, false) | (Operation::Inspect, true) => (),
                _ => return Err(Failure::Unverified),
            }
            let lease = entry.insert(Lease::acquire(&cmd, name.clone(), resume, obs)?);
            if !resume {
                effect = lease.install(&cmd);
            }
        }
        let lease = self
            .held
            .get_mut(&binding.group)
            .ok_or(Failure::Unverified)?;
        if name != lease.name {
            return Err(Failure::Conflict);
        }
        let reading = lease.inspect(&cmd, obs);
        if matches!(reading, Err(Failure::Conflict)) {
            obs.verified_owner = false;
        }
        effect?;
        reading?;
        if work.operation == Operation::Revoke {
            lease.detach(&cmd, obs)?;
            self.held.remove(&binding.group);
        } else {
            lease.inspected = true;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian::{runtime::Coordinator, scenario::*};
    #[test]
    fn kernel_names_include_both_generations_and_the_original_launch() {
        let mut c = Coordinator::deferred(profile()).unwrap();
        register_apps(&mut c).unwrap();
        let b = Binding {
            group: Group::Tree(IDE),
            generation: 7,
        };
        c.request_guard(A, b, Operation::Guard).unwrap();
        let w = c.state(A).unwrap().work.unwrap();
        let mut route = w;
        route.instance.generation += 1;
        let mut group = w;
        group.binding.as_mut().unwrap().generation += 1;
        let mut launch = w;
        launch.binding.as_mut().unwrap().group =
            Group::Tree(guardian::domain::ProcessId { launch: 11, ..IDE });
        let names = [w, route, group, launch].map(|work| key("a", work).unwrap());
        assert_eq!(
            names
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            4
        );
        assert_ne!(names[0], key("b", w).unwrap());
    }
}
