fn main() -> Result<(), guardian_linux::process_group::GroupError> {
    guardian_linux::process_group::helper::member(1, true)
}
