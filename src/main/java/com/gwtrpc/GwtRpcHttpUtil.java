package com.gwtrpc;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Shared utilities:
 *  - raw HTTP string → HttpRequest (via HttpService from Host header)
 *  - GWT-RPC body split / join
 *  - Content-Length update
 *  - body extraction / replacement (index-based, deterministic)
 */
public class GwtRpcHttpUtil {

    // ------------------------------------------------------------------ //
    //  HTTP request building                                               //
    // ------------------------------------------------------------------ //

    /**
     * Build a Montoya HttpRequest from a raw HTTP string.
     * Parses Host header to construct HttpService (host, port, https).
     * Fix for bug #3: HttpRequest.httpRequest(string) alone does not attach
     * a service, causing "invalid data" on send.
     */
    public static HttpRequest buildRequest(String rawRequest) {
        // Determine header / body boundary
        int sepIdx = findHeaderBodySep(rawRequest);
        String headerPart = sepIdx >= 0 ? rawRequest.substring(0, sepIdx) : rawRequest;

        // Parse Host header
        String host  = "localhost";
        int    port  = 443;
        boolean https = true;

        for (String line : headerPart.split("\\r?\\n")) {
            if (line.toLowerCase().startsWith("host:")) {
                String hostValue = line.substring(5).trim();
                if (hostValue.contains(":")) {
                    String[] parts = hostValue.split(":", 2);
                    host = parts[0].trim();
                    try { port = Integer.parseInt(parts[1].trim()); } catch (NumberFormatException ignored) {}
                    https = (port == 443);
                } else {
                    host  = hostValue;
                    port  = 443;
                    https = true;
                }
                break;
            }
        }

        HttpService service = HttpService.httpService(host, port, https);
        byte[] rawBytes = rawRequest.getBytes(StandardCharsets.UTF_8);
        return HttpRequest.httpRequest(service, burp.api.montoya.core.ByteArray.byteArray(rawBytes));
    }

    // ------------------------------------------------------------------ //
    //  Body extraction / replacement (deterministic — fix for bug #4)     //
    // ------------------------------------------------------------------ //

    /** Returns the byte-offset where the body starts (after the blank line). */
    public static int findHeaderBodySep(String raw) {
        int crlf = raw.indexOf("\r\n\r\n");
        if (crlf >= 0) return crlf + 4;
        int lf = raw.indexOf("\n\n");
        if (lf >= 0) return lf + 2;
        return -1;
    }

    public static String extractBody(String raw) {
        int idx = findHeaderBodySep(raw);
        return idx >= 0 ? raw.substring(idx) : "";
    }

    /**
     * Replace body in raw request using the deterministic separator index.
     * Does NOT use lastIndexOf(body) — that breaks when body is edited.
     */
    public static String replaceBody(String raw, String newBody) {
        int idx = findHeaderBodySep(raw);
        if (idx < 0) return raw + newBody;
        return raw.substring(0, idx) + newBody;
    }

    public static String updateContentLength(String raw, int length) {
        return raw.replaceAll("(?i)(Content-Length:\\s*)\\d+", "$1" + length);
    }

    // ------------------------------------------------------------------ //
    //  GWT-RPC field split / join                                          //
    // ------------------------------------------------------------------ //

    /**
     * Split GWT-RPC body on '|'.
     * Trailing empty token from a body that ends with '|' is preserved
     * so round-trip join reproduces the original exactly.
     */
    public static List<String> splitGwt(String body) {
        List<String> tokens = new ArrayList<>();
        String[] parts = body.split("\\|", -1);
        for (String p : parts) tokens.add(p);
        return tokens;
    }

    public static String joinGwt(List<String> tokens) {
        return String.join("|", tokens);
    }

    /**
     * Rebuild raw request with new GWT-RPC field values.
     * Updates Content-Length automatically.
     */
    public static String rebuildRequest(String raw, List<String> newTokens) {
        String newBody  = joinGwt(newTokens);
        String newRaw   = replaceBody(raw, newBody);
        int    bodyLen  = newBody.getBytes(StandardCharsets.UTF_8).length;
        return updateContentLength(newRaw, bodyLen);
    }
}
