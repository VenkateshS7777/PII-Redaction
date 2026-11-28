# OSF TOOL

A curated collection of offensive security extensions, An appsec engineer developed tool designed to support penetration testing, vulnerability assessments and comprehensive security testing.

Built by testers, for testers - enabling secure, efficient and responsible agentic penetration testing workflows while ensuring sensitive Personally Identifiable Information (PII) remains protected throughout the process.

## PII Redaction:

Burp Suite extension (Jython / Python 2.7). Redacts authentication tokens, cookies, and PII from HTTP requests so you can share or analyse them without leaking sensitive data.

## What it does:

Right-click a request in **Repeater** or in **Proxy > Intercept** (or Proxy history) and choose **PII redaction**. The extension:

1. Strips authentication tokens, cookies and PII (emails, phone numbers, SSNs, cards, addresses, postcodes, known secret keys) from the request.
2. Sends the cleaned copy to a Repeater tab. Nothing is written to disk.
3. Prints an insertion-point checklist (endpoint + every parameter and its location) to the extension's Output tab.

The request line (`METHOD path HTTP/x`) is left intact so the request still routes; redaction is applied to header values, the query string and the body.

## How to load:

1. Open Burp Suite.
2. Ensure the **Jython standalone JAR** is configured under **Extender > Options**.
3. Go to **Extender > Extensions > Add**.
4. Set **Extension type** to **Python**.
5. Select `PII-Redaction.py` from this folder.
6. Confirm the extension loads without errors in the Extender output.

## How to use:

1. Capture or select a request in **Proxy** (Intercept / HTTP history) or **Repeater**.
2. Right-click the request and choose **PII redaction**.
3. Open the new **Repeater** tab containing the redacted request.
4. Review the insertion-point checklist in the extension **Output** tab and/or the **PII Checklist** suite tab.
5. Optionally toggle redaction and payload options on the **PII Redaction** suite tab.

## Notes:

- For authorised testing only when using the optional injection payload checklist.
- Redacted content is replaced with `[REDACTED]`; no request data is persisted to disk by the extension.
