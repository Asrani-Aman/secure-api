//! Reading the API key a request presents.

use actix_web::HttpRequest;

/// The key header was sent more than once, or its value is not text.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UnreadableKeyHeader;

/// The text of the request's key header, or `None` when the request has no
/// such header.
///
/// A request that sends the header twice is refused. Choosing one of two
/// keys would let the sender decide which one this service checks.
pub(crate) fn presented_key<'r>(
    request: &'r HttpRequest,
    header: &str,
) -> Result<Option<&'r str>, UnreadableKeyHeader> {
    let mut values = request.headers().get_all(header);

    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(UnreadableKeyHeader);
    }

    match first.to_str() {
        Ok(text) => Ok(Some(text)),
        Err(_) => Err(UnreadableKeyHeader),
    }
}

#[cfg(test)]
mod tests {
    use actix_web::test::TestRequest;

    use super::*;

    #[test]
    fn reads_one_text_header_and_refuses_a_repeated_or_non_text_one() {
        let absent = TestRequest::default().to_http_request();
        assert_eq!(presented_key(&absent, "api-key"), Ok(None));

        let once = TestRequest::default()
            .insert_header(("api-key", "dev_abc"))
            .to_http_request();
        assert_eq!(presented_key(&once, "api-key"), Ok(Some("dev_abc")));

        let twice = TestRequest::default()
            .append_header(("api-key", "dev_abc"))
            .append_header(("api-key", "dev_xyz"))
            .to_http_request();
        assert_eq!(presented_key(&twice, "api-key"), Err(UnreadableKeyHeader));

        let not_text = TestRequest::default()
            .insert_header(("api-key", &b"dev_\xff"[..]))
            .to_http_request();
        assert_eq!(
            presented_key(&not_text, "api-key"),
            Err(UnreadableKeyHeader)
        );
    }
}
