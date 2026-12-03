//! What is read of the XML the archive answers with: the keys of a listing
//! and the code of a refusal. The keys are the ones `pgated` wrote, made of
//! characters XML leaves alone.

/// One page of `ListObjectsV2`.
pub(super) struct Page {
    pub keys: Vec<String>,
    /// The token that asks for the next page, when there is one.
    pub next: Option<String>,
}

pub(super) fn read(xml: &str) -> Page {
    let truncated = element(xml, "IsTruncated").is_some_and(|value| value == "true");
    Page {
        keys: elements(xml, "Key").map(unescaped).collect(),
        next: element(xml, "NextContinuationToken")
            .filter(|_| truncated)
            .map(unescaped),
    }
}

/// `<Code>: <Message>` of an error answer, or its first characters when it
/// is not one.
pub(super) fn refusal(xml: &str) -> String {
    match (element(xml, "Code"), element(xml, "Message")) {
        (Some(code), Some(message)) => format!("{}: {}", unescaped(code), unescaped(message)),
        (Some(code), None) => unescaped(code),
        _ => xml.chars().take(200).collect(),
    }
}

fn elements<'a>(xml: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> {
    let (open, close) = (format!("<{name}>"), format!("</{name}>"));
    let mut rest = xml;
    std::iter::from_fn(move || {
        let start = rest.find(&open)? + open.len();
        let end = start + rest[start..].find(&close)?;
        let value = &rest[start..end];
        rest = &rest[end + close.len()..];
        Some(value)
    })
}

fn element<'a>(xml: &'a str, name: &'a str) -> Option<&'a str> {
    elements(xml, name).next()
}

fn unescaped(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listing_gives_its_keys_and_the_way_to_the_next_page() {
        let page = read(
            "<ListBucketResult><IsTruncated>true</IsTruncated>\
             <Contents><Key>p/sessions/ab/000000.jsonl.gz</Key><Size>3</Size></Contents>\
             <Contents><Key>p/sessions/ab/000001.jsonl.gz</Key></Contents>\
             <NextContinuationToken>a&amp;b=</NextContinuationToken></ListBucketResult>",
        );
        assert_eq!(
            page.keys,
            ["p/sessions/ab/000000.jsonl.gz", "p/sessions/ab/000001.jsonl.gz"]
        );
        assert_eq!(page.next.as_deref(), Some("a&b="));
    }

    #[test]
    fn the_last_page_has_no_next() {
        let page = read("<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>");
        assert!(page.keys.is_empty());
        assert!(page.next.is_none());
    }

    #[test]
    fn a_refusal_is_its_code_and_message() {
        let xml = "<Error><Code>AccessDenied</Code><Message>no &amp; no</Message></Error>";
        assert_eq!(refusal(xml), "AccessDenied: no & no");
        assert_eq!(refusal("gateway timeout"), "gateway timeout");
    }
}
