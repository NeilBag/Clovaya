use crate::model::{SchedulerSettings, SchedulerStatus};
use crate::util;

pub const TASK_NAME: &str = "ClovayaClean";
pub const TASK_PATH: &str = r"\Clovaya\";

pub fn status() -> SchedulerStatus {
    let script = r#"
try {
  $t = Get-ScheduledTask -TaskName 'ClovayaClean' -TaskPath '\Clovaya\' -ErrorAction Stop
  $i = Get-ScheduledTaskInfo -TaskName 'ClovayaClean' -TaskPath '\Clovaya\' -ErrorAction Stop
  [pscustomobject]@{
    exists = $true
    status = $t.State.ToString()
    next = if ($i.NextRunTime) { $i.NextRunTime.ToString('o') } else { '' }
    last = if ($i.LastRunTime) { $i.LastRunTime.ToString('o') } else { '' }
    task_name = $t.TaskName
    command = (@($t.Actions) | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; '
  } | ConvertTo-Json -Compress
} catch {
  [pscustomobject]@{
    exists = $false
    status = 'Not scheduled'
    next = ''
    last = ''
    task_name = 'ClovayaClean'
    command = ''
  } | ConvertTo-Json -Compress
}
"#;
    let out = util::run_powershell(script).unwrap_or_default();
    let value: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
    SchedulerStatus {
        exists: value
            .get("exists")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        status: value
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("Not scheduled")
            .into(),
        next_run: value
            .get("next")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .into(),
        last_run: value
            .get("last")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .into(),
        task_name: value
            .get("task_name")
            .and_then(|v| v.as_str())
            .unwrap_or(TASK_NAME)
            .into(),
        command: value
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .into(),
    }
}

pub fn create(settings: &SchedulerSettings) -> Result<SchedulerStatus, String> {
    let exe = std::env::current_exe().map_err(|e| format!("Could not find Clovaya.exe: {e}"))?;
    let exe = exe.to_string_lossy().to_string();
    let time = if settings.start_time.trim().is_empty() {
        "12:00"
    } else {
        settings.start_time.trim()
    };
    let trigger = match settings.frequency {
        1 => {
            let days = week_days(&settings.days);
            format!(
                "New-ScheduledTaskTrigger -Weekly -DaysOfWeek {} -At {}",
                days,
                util::ps_quote(time)
            )
        }
        2 => {
            let day = settings.days.first().copied().unwrap_or(1).clamp(1, 28);
            format!(
                "New-ScheduledTaskTrigger -Monthly -DaysOfMonth {} -At {}",
                day,
                util::ps_quote(time)
            )
        }
        3 => "New-ScheduledTaskTrigger -AtLogOn".to_string(),
        _ => format!(
            "New-ScheduledTaskTrigger -Daily -At {}",
            util::ps_quote(time)
        ),
    };
    let arguments = if settings.cleaning_type == 1 {
        "/AUTOSC"
    } else {
        "/AUTO"
    };
    let script = format!(
        r#"
$ErrorActionPreference = 'Stop'
$action = New-ScheduledTaskAction -Execute {exe} -Argument {args}
$trigger = {trigger}
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -DontStopOnIdleEnd -ExecutionTimeLimit (New-TimeSpan -Hours 2) -MultipleInstances IgnoreNew
$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName 'ClovayaClean' -TaskPath '\Clovaya\' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Description 'Clovaya automatic cleaning. Runs only while this user is signed in.' -Force | Out-Null
'ok'
"#,
        exe = util::ps_quote(&exe),
        args = util::ps_quote(arguments),
        trigger = trigger
    );
    util::run_powershell(&script)?;
    Ok(status())
}

fn week_days(days: &[u32]) -> String {
    if days.is_empty() {
        return "Monday".into();
    }
    let names = [
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
    ];
    days.iter()
        .filter_map(|d| names.get(*d as usize))
        .copied()
        .collect::<Vec<_>>()
        .join(",")
}

pub fn delete() -> Result<(), String> {
    let script = r#"
$ErrorActionPreference = 'Stop'
try {
  Unregister-ScheduledTask -TaskName 'ClovayaClean' -TaskPath '\Clovaya\' -Confirm:$false -ErrorAction Stop
} catch {
  if ($_.Exception.Message -notmatch 'cannot find|not found') { throw }
}
'ok'
"#;
    util::run_powershell(script).map(|_| ())
}

pub fn run_now() -> Result<String, String> {
    let script = r#"
$ErrorActionPreference = 'Stop'
Start-ScheduledTask -TaskName 'ClovayaClean' -TaskPath '\Clovaya\'
'ok'
"#;
    util::run_powershell(script)?;
    Ok("Scheduled clean started.".into())
}

pub fn set_enabled(enabled: bool) -> Result<(), String> {
    let script = if enabled {
        r#"
$ErrorActionPreference = 'Stop'
Enable-ScheduledTask -TaskName 'ClovayaClean' -TaskPath '\Clovaya\' | Out-Null
'ok'
"#
    } else {
        r#"
$ErrorActionPreference = 'Stop'
Disable-ScheduledTask -TaskName 'ClovayaClean' -TaskPath '\Clovaya\' | Out-Null
'ok'
"#
    };
    util::run_powershell(script).map(|_| ())
}
