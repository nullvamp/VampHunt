//! Local review of saved commands, access settings and authentication messages.
use crate::mac_recovery::{link, Review};
use rusqlite::{Connection, OptionalExtension, Result};

fn unique(db: &Connection, id: i64, out: &mut Review, role: &str, condition: &str) -> Result<()> {
    let sql = format!(
        "SELECT b.event_id FROM mac_access a JOIN mac_access b
        ON b.scope=a.scope AND b.account=a.account AND b.event_id<>a.event_id
        WHERE a.event_id=? AND {condition} LIMIT 2"
    );
    let mut q = db.prepare_cached(&sql)?;
    let mut rows = q.query([id])?;
    let Some(first) = rows.next()? else {
        return Ok(());
    };
    let other = first.get(0)?;
    if rows.next()?.is_some() {
        out.details.push(format!(
            "Multiple records fit the {}. No single entry was selected.",
            role.to_lowercase()
        ));
    } else {
        link(db, out, Some(other), role)?;
    }
    Ok(())
}

// Distinct timestamps keep duplicate copies of the same failed attempt
// from meeting the threshold. Never combine protocols, accounts or hosts.
pub(crate) fn failures(db: &Connection, id: i64) -> Result<Vec<i64>> {
    let mut q=db.prepare_cached("SELECT min(b.event_id) FROM mac_access a JOIN mac_access b
        ON a.scope=b.scope AND a.account=b.account AND a.peer=b.peer
        AND b.kind=CASE a.kind WHEN 'macos_access_ssh_ok' THEN 'macos_access_ssh_failed'
            WHEN 'macos_access_screen_ok' THEN 'macos_access_screen_failed' END
        WHERE a.event_id=? AND a.account<>'' AND a.peer<>'' AND b.setting IS NULL AND b.stamp<a.stamp
        AND b.stamp>=strftime('%Y-%m-%d %H:%M:%S',substr(a.stamp,1,19),'-10 minutes')||substr(a.stamp,20)
        AND NOT EXISTS (SELECT 1 FROM mac_access c WHERE c.scope=a.scope AND c.account=a.account AND c.peer=a.peer
        AND c.kind=a.kind AND c.stamp>=b.stamp AND c.stamp<a.stamp)
        GROUP BY b.stamp ORDER BY b.stamp DESC LIMIT 10")?;
    let ids = q
        .query_map([id], |r| r.get(0))?
        .collect::<Result<Vec<_>>>()?;
    Ok(ids)
}

pub fn review(db: &Connection, id: i64) -> Result<Option<Review>> {
    let Some((kind, stamp, session, history)) = db
        .query_row(
            "SELECT kind,stamp,session,filename FROM mac_access WHERE event_id=?",
            [id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(None);
    };
    let (confidence,reason)=match kind.as_str(){
        "macos_access_history"=>("Saved","A shell saved this command. History can contain copied or edited entries. It cannot establish the outcome."),
        "macos_access_session"=>("Recorded","Terminal saved a restoration timestamp. It does not give the start of the session."),
        "macos_access_startup"=>("Configured","The shell startup file references this path. Whether the command ran depends on the shell and its startup conditions."),
        "macos_access_key"=>("Configured","The public key was listed in the account's authorized keys. Check for a successful login with the same fingerprint."),
        "macos_access_host"=>("Recorded","A known host entry records a trust setting. It can be added manually and has no reliable connection time."),
        "macos_access_sshd"=>("Configured","This SSH server directive can depend on other files or Match conditions. It cannot establish that Remote Login was running."),
        "macos_access_grant"=>("Configured","This sudo policy entry may have other restrictions or overrides. Check the original policy and command logs."),
        "macos_access_sudo"=>("Accepted","Sudo accepted the command for the recorded target account. The program's result is unknown."),
        "macos_access_denied"=>("Denied","Sudo denied this command request."),
        "macos_access_ssh_ok"|"macos_access_screen_ok"=>("Authenticated","The service recorded successful authentication. This does not identify later actions or establish who controlled the client."),
        "macos_access_ssh_failed"|"macos_access_screen_failed"=>("Failed","The service recorded an unsuccessful authentication attempt."),
        _=>return Ok(None),
    };
    let mut out = Review {
        confidence: confidence.into(),
        reason: reason.into(),
        ..Default::default()
    };
    if stamp.is_none()
        && matches!(
            confidence,
            "Authenticated" | "Failed" | "Accepted" | "Denied" | "Saved"
        )
    {
        out.details.push(
            "No reliable UTC timestamp was available. Timed comparisons were skipped.".into(),
        );
    }
    if kind == "macos_access_history" {
        if history.ends_with(".history") {
            out.details.push(
                "This session snapshot may include commands inherited from earlier sessions."
                    .into(),
            );
        }
        if session.is_some() {
            unique(
                db,
                id,
                &mut out,
                "Terminal session marker",
                "b.kind='macos_access_session' AND a.shell=b.shell AND a.session=b.session",
            )?;
        }
        if stamp.is_some() {
            unique(db,id,&mut out,"Sudo log at the same path","b.kind IN ('macos_access_sudo','macos_access_denied')
                AND a.program IN ('sudo','/usr/bin/sudo') AND a.setting=b.program AND substr(a.setting,1,1)='/'
                AND abs(julianday(replace(a.stamp,' UTC',''))-julianday(replace(b.stamp,' UTC','')))<=5.0/86400")?;
        }
    }
    if kind == "macos_access_ssh_ok" {
        unique(
            db,
            id,
            &mut out,
            "Matching authorized key",
            "b.kind='macos_access_key' AND a.fingerprint=b.fingerprint AND a.method='publickey'",
        )?;
    }
    if kind == "macos_access_key" {
        unique(
            db,
            id,
            &mut out,
            "Successful SSH authentication",
            "b.kind='macos_access_ssh_ok' AND a.fingerprint=b.fingerprint AND b.method='publickey'",
        )?;
    }
    if matches!(
        kind.as_str(),
        "macos_access_ssh_ok" | "macos_access_screen_ok"
    ) {
        for other in failures(db, id)? {
            link(db, &mut out, Some(other), "Earlier failed authentication")?;
        }
    }
    if matches!(kind.as_str(), "macos_access_sudo" | "macos_access_denied") {
        unique(db,id,&mut out,"Saved sudo command","b.kind='macos_access_history' AND b.program IN ('sudo','/usr/bin/sudo')
            AND b.setting=a.program AND substr(b.setting,1,1)='/' AND
            abs(julianday(replace(a.stamp,' UTC',''))-julianday(replace(b.stamp,' UTC','')))<=5.0/86400")?;
        if kind == "macos_access_sudo" {
            unique(db,id,&mut out,"Related sudo policy","b.kind='macos_access_grant' AND b.peer='ALL' AND (b.program=a.program OR b.program='ALL')
                AND (b.target IN ('ALL','ALL:ALL') OR b.target=a.target)")?;
        }
    }
    if !out.links.is_empty()
        && matches!(
            kind.as_str(),
            "macos_access_history" | "macos_access_sudo" | "macos_access_denied"
        )
    {
        out.details.push(
            "Linked entries provide context. The same command may appear in several history files."
                .into(),
        );
    }
    Ok(Some(out))
}
