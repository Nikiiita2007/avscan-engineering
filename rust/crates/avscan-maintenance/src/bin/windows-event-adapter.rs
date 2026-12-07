fn main() -> anyhow::Result<()> {
    avscan_maintenance::run(avscan_maintenance::Module::WindowsEvents)
}
