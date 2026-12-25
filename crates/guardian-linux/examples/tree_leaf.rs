fn main() -> Result<(), guardian_linux::process_group::GroupError> {
    let depth = if std::env::args().nth(1).as_deref() == Some("root") {
        0
    } else {
        1
    };
    guardian_linux::process_group::helper::member(depth, true)
}
