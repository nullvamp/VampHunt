use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::io::BufReader;

fn number(request: &Value, i: usize) -> Result<usize> {
    Ok(request[i].as_u64().ok_or("Invalid request.")?.try_into()?)
}
fn dispatch(
    req: &Value,
    reader: &mut scan::Reader,
    views: &mut case::Views,
    case: &str,
) -> Result<Value> {
    match req[0].as_str() {
        Some("list") => reader.list(number(req, 1)?, number(req, 2)?),
        Some("exclude_link") => reader.exclude_link(number(req, 1)?),
        Some("read") => reader.read(
            number(req, 1)?,
            req[2].as_u64().ok_or("Invalid offset")?,
            number(req, 3)?,
        ),
        Some("case") => views.page(
            case,
            req[1].as_str().ok_or("Invalid view.")?,
            req[2].as_u64().ok_or("Missing offset.")?,
        ),
        _ => Err("Unexpected request from the script VM.".into()),
    }
}
fn send(output: &mut impl Write, data: &[u8]) -> Result<()> {
    output.write_all(data)?;
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}
pub(super) fn run(job: &Job) -> Result<Table> {
    Session::new(job)?.command(job)
}
pub(super) struct Session {
    _machine: runtime::Machine,
    output: std::fs::File,
    input: BufReader<std::fs::File>,
    reader: scan::Reader,
    state: u8,
}
impl Session {
    pub(super) fn new(job: &Job) -> Result<Self> {
        if let Some(m) = &job.mount {
            m.validate()?;
        }
        let reader = scan::Reader::new(job)?;
        let mut machine = runtime::launch()?;
        let output = machine.connect()?;
        let input = BufReader::new(output.try_clone()?);
        Ok(Self {
            _machine: machine,
            output,
            input,
            reader,
            state: 0,
        })
    }
    pub(super) fn command(&mut self, job: &Job) -> Result<Table> {
        let mut output = &mut self.output;
        let input = &mut self.input;
        let reader = &mut self.reader;
        let mut state = self.state;
        if state == 2 {
            send(&mut output, &serde_json::to_vec(&job.code)?)?;
        }
        let mut views = case::Views::default();
        loop {
            let mut buf = vec![];
            input.by_ref().take(4_100_000).read_until(b'\n', &mut buf)?;
            if buf.pop() != Some(b'\n') {
                return Err("The isolated VM stopped. Check Windows Hypervisor Platform, available RAM and the runtime pack.".into());
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            if buf == b"VHREADY1" && state == 0 {
                send(
                    &mut output,
                    STANDARD.encode(include_bytes!("guest.py")).as_bytes(),
                )?;
                state = 1;
            } else if buf == b"NEXT" && state == 1 {
                let hints: Value =
                    serde_json::from_str(include_str!("../../../../../src/labHints.json"))?;
                let request = json!({
                    "language":job.language, "code":job.code, "mount":job.mount,
                    "terminal":job.terminal.is_some(),
                    "console":include_str!("console.py").replace("\r\n","\n"),
                    "helpers":include_str!("vh.py").replace("\r\n","\n"),
                    "powershell":include_str!("lab.ps1"), "hints":hints
                });
                send(&mut output, &serde_json::to_vec(&request)?)?;
                state = 2;
            } else if let Some(raw) = buf.strip_prefix(b"FAIL ") {
                let msg = STANDARD.decode(raw)?;
                return Err(format!(
                    "Isolated runtime failed. {}",
                    String::from_utf8_lossy(&msg)
                        .chars()
                        .take(1800)
                        .collect::<String>()
                )
                .into());
            } else if state == 2 {
                if let Some(raw) = buf.strip_prefix(b"GET ") {
                    if raw.len() > 1024 {
                        return Err("Invalid VM request.".into());
                    }
                    let req = serde_json::from_slice(raw)?;
                    let value = match dispatch(&req, reader, &mut views, &job.case) {
                        Ok(v) => json!({"ok":v}),
                        Err(e) => {
                            reader.failure(&req, e.as_ref());
                            json!({"error":e.to_string()})
                        }
                    };
                    send(&mut output, &serde_json::to_vec(&value)?)?;
                } else if let Some(raw) = buf.strip_prefix(b"DONE ") {
                    self.state = state;
                    let mut table = reader.snapshot()?;
                    let raw = std::str::from_utf8(raw)?;
                    if job.terminal.is_some() {
                        let (ended, tail) = raw.split_once(' ').ok_or("Missing terminal status")?;
                        let (cwd, tail) =
                            tail.split_once(' ').ok_or("Missing terminal directory")?;
                        table.cwd = Some(String::from_utf8(STANDARD.decode(cwd)?)?);
                        table.ended = ended == "1";
                        return result(table, tail);
                    }
                    return result(table, raw);
                } else {
                    return Err("Invalid VM response.".into());
                }
            } else {
                return Err("The isolated runtime did not start correctly.".into());
            }
        }
    }
}
pub(super) fn result(mut table: Table, raw: &str) -> Result<Table> {
    let mut fields = raw.split(' ');
    let code = fields.next().ok_or("Missing status")?.parse::<i32>()?;
    let clipped = fields.next() == Some("1");
    let stdout = STANDARD.decode(fields.next().ok_or("Missing standard output")?)?;
    let stderr = STANDARD.decode(fields.next().ok_or("Missing standard error")?)?;
    let err = String::from_utf8_lossy(&stderr).trim().to_owned();
    if code != 0 {
        let message = format!(
            "Script exited with status {code}.\n{}",
            if err.is_empty() {
                String::from_utf8_lossy(&stdout)
                    .chars()
                    .take(4000)
                    .collect()
            } else {
                err.clone()
            }
        );
        if table.cwd.is_none() && table.skipped + table.excluded == 0 {
            return Err(message.into());
        }
        table.error = Some(message);
        if table.cwd.is_none() {
            return Ok(table);
        }
    }
    if !err.is_empty() && code == 0 {
        table.diagnostics = Some(err)
    }
    table.more = clipped;
    let text = String::from_utf8_lossy(&stdout);
    let lines: Vec<_> = text.lines().take(2001).collect();
    table.total = text.lines().count();
    table.matched = table.total;
    let mut columns = vec![];
    let mut rows = vec![];
    // JSON objects become a grid. Preserve plain/mixed console output verbatim.
    let structured = table.cwd.is_none()
        && lines.iter().take(2000).all(|line| {
            if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(line) {
                for key in obj.keys() {
                    if key.len() > 160 || key.is_empty() {
                        return false;
                    }
                    if !columns.contains(key) {
                        columns.push(key.clone())
                    }
                    if columns.len() > 48 {
                        return false;
                    }
                }
                rows.push(obj);
                true
            } else {
                false
            }
        });
    if structured && !columns.is_empty() {
        table.columns = columns;
        for obj in rows {
            let values = table
                .columns
                .iter()
                .map(|k| match obj.get(k) {
                    Some(Value::String(s)) => s.clone(),
                    None => String::new(),
                    Some(v) => v.to_string(),
                })
                .collect();
            if !table.push(values)? {
                break;
            }
        }
    } else {
        table.columns = vec!["Output".into()];
        for line in lines.into_iter().take(2000) {
            if !table.push(vec![line.to_owned()])? {
                break;
            }
        }
    }
    table.more |= table.rows.len() < table.total;
    Ok(table)
}
