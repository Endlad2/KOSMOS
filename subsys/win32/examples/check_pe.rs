//! Compare a real on-disk executable with KOSMOS's Win32 export table.
use kosmos_pe::{for_each_import, parse, resource_by_id, MACHINE_AMD64};
use std::collections::BTreeSet;
use std::process::ExitCode;

fn run() -> Result<bool, String> {
    let mut args = std::env::args_os().skip(1);
    let path = args.next().ok_or("Usage: check_pe <x64.exe> [numeric-dialog-id]")?;
    let dialog = args.next().map(|arg| {
        arg.to_string_lossy().parse::<u16>().map_err(|_| "invalid numeric dialog ID")
    }).transpose()?;
    if args.next().is_some() {
        return Err("Usage: check_pe <x64.exe> [numeric-dialog-id]".into());
    }
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    let image = parse(&data).map_err(|e| format!("PE header: {e:?}"))?;
    if image.machine != MACHINE_AMD64 || !image.is_64 {
        return Err("KOSMOS requires an x86-64 PE32+ executable".into());
    }

    let modules = kosmos_win32::modules::table();
    let mut missing = BTreeSet::new();
    let mut missing_count = 0;
    let total = for_each_import(&data, &image, |dll, import, _| {
        let lower = dll.to_ascii_lowercase();
        let module = lower.strip_suffix(".dll").unwrap_or(&lower);
        let matched = import.as_str().is_some_and(|symbol| {
            kosmos_win32::crt_data::Export::from_import(dll, symbol).is_some() ||
            modules.iter().any(|(name, exports)| module == *name &&
                exports.iter().any(|export| export.name.eq_ignore_ascii_case(symbol)))
        });
        if !matched {
            missing_count += 1;
            let name = import.as_str().map(str::to_owned)
                .unwrap_or_else(|| format!("#{}", import.ordinal));
            missing.insert(format!("{dll}!{name}"));
        }
        Ok(())
    }).map_err(|e| format!("PE imports: {e:?}"))?;
    for name in missing {
        println!("missing {name}");
    }
    if let Some(id) = dialog {
        let resource = resource_by_id(&data, &image, 5, id, 1033)
            .map_err(|e| format!("PE resource: {e:?}"))?
            .ok_or_else(|| format!("RT_DIALOG #{id} not found"))?;
        let template = kosmos_pe::dialog::Dialog::parse(resource)
            .map_err(|e| format!("dialog template: {e:?}"))?;
        let count = template.visit_controls(|_| {})
            .map_err(|e| format!("dialog controls: {e:?}"))?;
        println!("RT_DIALOG #{id}: {} bytes, {count} controls", resource.len());
    }
    println!("{total} static import entries, {missing_count} missing");
    Ok(missing_count == 0)
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}
