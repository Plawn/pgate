//! An independent reviewer signs the result of reading one complete journal.
//! Verification requires both trust anchors and the original journal.
use super::*;
use ring::signature::KeyPair;

const REPORT: &str = "pyle.audit.review.v1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Review {
    schema: String,
    verified_ms: u64,
    journal_public_key: String,
    result: Summary,
}

pub fn attest(
    journal: &Path,
    public: &str,
    signing_key: &Path,
    output: &Path,
) -> io::Result<Summary> {
    let result = verify(journal, public)?;
    let raw = Zeroizing::new(fs::read(signing_key)?);
    let key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&raw)
        .map_err(|_| invalid("expected a PKCS#8 DER reviewer key"))?;
    if STANDARD.encode(key.public_key().as_ref()) == public {
        return Err(invalid("reviewer must use an independent signing key"));
    }
    let review = Review {
        schema: REPORT.into(),
        verified_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_millis() as u64,
        journal_public_key: public.into(),
        result,
    };
    let bytes = serde_json::to_vec(&review)?;
    let signature = STANDARD.encode(key.sign(&bytes).as_ref());
    let mut options = File::options();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(output)?;
    write!(file, "{signature} ")?;
    file.write_all(&bytes)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(review.result)
}

pub fn check_report(
    journal: &Path,
    public: &str,
    report: &Path,
    reviewer: &str,
) -> io::Result<Summary> {
    let key = STANDARD
        .decode(reviewer)
        .map_err(|_| invalid("invalid reviewer key"))?;
    if reviewer == public {
        return Err(invalid("expected distinct public keys"));
    }
    let mut line = String::new();
    File::open(report)?
        .take(MAX_LINE + 1)
        .read_to_string(&mut line)?;
    if line.len() as u64 > MAX_LINE {
        return Err(invalid("review too large"));
    }
    let (signature, body) = line
        .strip_suffix('\n')
        .and_then(|s| s.split_once(' '))
        .ok_or_else(|| invalid("invalid review"))?;
    UnparsedPublicKey::new(&ED25519, key)
        .verify(
            body.as_bytes(),
            &STANDARD
                .decode(signature)
                .map_err(|_| invalid("invalid reviewer signature"))?,
        )
        .map_err(|_| invalid("review signature failed"))?;
    let review: Review = serde_json::from_str(body)?;
    if review.schema != REPORT
        || review.journal_public_key != public
        || review.result != verify(journal, public)?
    {
        return Err(invalid("review does not match the journal"));
    }
    Ok(review.result)
}
