use anyhow::Result;
use shonkpass::yubikey::YubiKeyBackend;
use shonkpass::yubikey::yubikit::YubikitBackend;

fn main() -> Result<()> {
    let mut yk = YubikitBackend::connect()?;
    let configured = yk.is_slot2_configured()?;
    println!("YubiKey connected! Slot 2 configured: {configured}");
    Ok(())
}
