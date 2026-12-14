//! Reading a header that a request may send only once.

use actix_web::HttpRequest;

/// The header was sent more than once, or its value is not text.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UnreadableHeader;

/// The text of the request's header `name`, or `None` when the request has
/// no such header.
///
/// A request that sends the header twice is refused. Choosing one of two
/// credentials would let the sender decide which one this service checks.
pub(crate) fn single_header_text<'r>(
    request: &'r HttpRequest,
    name: &str,
) -> Result<Option<&'r str>, UnreadableHeader> {
    let mut values = request.headers().get_all(name);

    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(UnreadableHeader);
    }

    match first.to_str() {
        Ok(text) => Ok(Some(text)),
        Err(_) => Err(UnreadableHeader),
    }
}

#[cfg(test)]
mod tests {
    use actix_web::test::TestRequest;

    use super::*;

    #[test]
    fn reads_one_text_header_and_refuses_a_repeated_or_non_text_one() {
        let absent = TestRequest::default().to_http_request();
        assert_eq!(single_header_text(&absent, "api-key"), Ok(None));

        let once = TestRequest::default()
            .insert_header(("api-key", "dev_abc"))
            .to_http_request();
        assert_eq!(single_header_text(&once, "api-key"), Ok(Some("dev_abc")));

        let twice = TestRequest::default()
            .append_header(("api-key", "dev_abc"))
            .append_header(("api-key", "dev_xyz"))
            .to_http_request();
        assert_eq!(single_header_text(&twice, "api-key"), Err(UnreadableHeader));

        let not_text = TestRequest::default()
            .insert_header(("api-key", &b"dev_\xff"[..]))
            .to_http_request();
        assert_eq!(
            single_header_text(&not_text, "api-key"),
            Err(UnreadableHeader)
        );
    }
}
