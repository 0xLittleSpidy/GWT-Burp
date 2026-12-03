package com.gwtrpc;

import java.util.*;
import java.util.regex.*;

/**
 * GWT *.cache.js analysis pipeline:
 *
 * 01 Beautification     — basic JS formatter (indents, newlines)
 * 02 String extraction  — all quoted string literals
 * 03 Function analysis  — function names + bodies
 * 04 GWT pattern detect — two modes:
 *      UNOBFUSCATED: RemoteServiceProxy$ServiceHelper, createForClass,
 *                    methodMapNative, $addString patterns
 *      OBFUSCATED:   FQN strings at fixed positions in string tables
 * 05 RPC extraction     — services, methods, types with hashes
 */
public class GwtRpcCacheParser {

    // ------------------------------------------------------------------ //
    //  Result containers                                                   //
    // ------------------------------------------------------------------ //

    public record RpcService(String fqn, String relativeUrl) {
        @Override public String toString() {
            return relativeUrl.isEmpty() ? fqn : fqn + "  →  " + relativeUrl;
        }
    }

    public record RpcMethod(String service, String methodName, List<String> paramTypes) {
        @Override public String toString() {
            return methodName + "(" + String.join(", ", paramTypes) + ")";
        }
    }

    public record ParseResult(
        String         sourceUrl,
        String         beautifiedJs,
        List<String>   extractedStrings,
        List<String>   functionNames,
        List<RpcService> services,
        List<RpcMethod>  methods,
        List<String>     types,
        List<String>     endpoints,
        boolean          obfuscated,
        String           report
    ) {}

    // ------------------------------------------------------------------ //
    //  Patterns — unobfuscated mode                                        //
    // ------------------------------------------------------------------ //

    // RemoteServiceProxy$ServiceHelper(this$static, 'methodName')
    private static final Pattern SVC_HELPER = Pattern.compile(
        "RemoteServiceProxy\\$ServiceHelper\\s*\\(\\s*\\S+\\s*,\\s*['\"]([^'\"]+)['\"]\\s*\\)");

    // createForClass('com.example.client', 'MyClass', N)
    private static final Pattern CREATE_FOR_CLASS = Pattern.compile(
        "createForClass\\s*\\(\\s*['\"]([^'\"]+)['\"]\\s*,\\s*['\"]([^'\"]+)['\"]");

    // result['com.example.Foo/123456'] = [...]   (TypeSerializer map)
    private static final Pattern TYPE_SERIALIZER = Pattern.compile(
        "result\\[['\"]([\\w$.]+(?:/\\d+)?)['\"]\\]\\s*=");

    // $addString(streamWriter, 'com.example.Foo/123456')
    private static final Pattern ADD_STRING = Pattern.compile(
        "\\$addString\\s*\\(\\s*\\w+\\s*,\\s*['\"]([^'\"]+)['\"]\\s*\\)");

    // UserService_Proxy or XyzService_Proxy class definition
    private static final Pattern PROXY_CLASS = Pattern.compile(
        "function\\s+(\\w+Service_Proxy|\\w+Rpc_Proxy|\\w+Facade_Proxy)\\s*\\(");

    // RemoteServiceProxy.call(this, getModuleBaseURL(), ...) inside a Proxy function
    private static final Pattern PROXY_BASE = Pattern.compile(
        "RemoteServiceProxy\\.call\\s*\\(\\s*this\\s*,\\s*([^,)]+)");

    // function $methodName(this$static, ...) — service stub functions
    private static final Pattern STUB_FUNC = Pattern.compile(
        "function\\s+\\$(\\w+)\\s*\\(\\s*this\\$static");

    // $addString(streamWriter, 'java.lang.String/...') — param type in stub
    private static final Pattern STUB_PARAM = Pattern.compile(
        "\\$addString\\s*\\(\\s*streamWriter\\s*,\\s*['\"]([\\w$.]+/\\d+)['\"]\\s*\\)");

    // ------------------------------------------------------------------ //
    //  Patterns — obfuscated mode (FQN in string literals)                //
    // ------------------------------------------------------------------ //

    private static final Pattern FQN_STRING = Pattern.compile(
        "['\"](((?:[a-z][a-z0-9_]*\\.)+[A-Z][A-Za-z0-9_$]*(?:/\\d+)?))['\"]");

    private static final Pattern URL_STRING = Pattern.compile(
        "['\"](/[A-Za-z0-9/_\\-.]+)['\"]");

    private static final Pattern SERVICE_SUFFIX = Pattern.compile(
        "(?:Service|ServiceAsync|Rpc|RpcAsync|Facade|Gateway|Controller)(?:/\\d+)?$");

    // ------------------------------------------------------------------ //
    //  Pipeline entry point                                                //
    // ------------------------------------------------------------------ //

    public static ParseResult parse(String sourceUrl, String jsContent) {
        // 01 Beautify
        String beautified = beautify(jsContent);

        // 02 String extraction
        List<String> strings = extractStrings(jsContent);

        // 03 Function names
        List<String> functions = extractFunctions(jsContent);

        // 04 Detect mode
        boolean obfuscated = isObfuscated(jsContent);

        // 05 RPC extraction
        List<RpcService> services;
        List<RpcMethod>  methods;
        List<String>     types;
        List<String>     endpoints;

        if (!obfuscated) {
            services  = extractServicesUnobf(jsContent);
            methods   = extractMethodsUnobf(jsContent, services);
            types     = extractTypesUnobf(jsContent);
            endpoints = extractEndpointsUnobf(jsContent);
        } else {
            services  = extractServicesObf(strings);
            methods   = new ArrayList<>(); // limited in obf mode
            types     = extractTypesObf(strings);
            endpoints = extractEndpointsObf(jsContent, strings);
        }

        String report = buildReport(sourceUrl, obfuscated, services, methods, types, endpoints);

        return new ParseResult(sourceUrl, beautified, strings, functions,
                               services, methods, types, endpoints, obfuscated, report);
    }

    // ------------------------------------------------------------------ //
    //  01 Beautification                                                   //
    // ------------------------------------------------------------------ //

    public static String beautify(String js) {
        StringBuilder out   = new StringBuilder();
        int           indent = 0;
        boolean       inStr  = false;
        char          strCh  = 0;
        boolean       escape = false;

        for (int i = 0; i < js.length(); i++) {
            char c = js.charAt(i);

            if (escape) { out.append(c); escape = false; continue; }
            if (c == '\\' && inStr) { out.append(c); escape = true; continue; }

            if (!inStr && (c == '\'' || c == '"')) {
                inStr = true; strCh = c; out.append(c); continue;
            }
            if (inStr && c == strCh) {
                inStr = false; out.append(c); continue;
            }
            if (inStr) { out.append(c); continue; }

            switch (c) {
                case '{':
                    out.append(" {\n").append("  ".repeat(++indent));
                    break;
                case '}':
                    if (indent > 0) indent--;
                    out.append("\n").append("  ".repeat(indent)).append("}");
                    if (i + 1 < js.length()) {
                        char next = js.charAt(i + 1);
                        if (next != ',' && next != ')' && next != ';') out.append("\n");
                    }
                    break;
                case ';':
                    out.append(";\n").append("  ".repeat(indent));
                    break;
                case ',':
                    out.append(",\n").append("  ".repeat(indent));
                    break;
                default:
                    out.append(c);
            }
        }
        return out.toString();
    }

    // ------------------------------------------------------------------ //
    //  02 String extraction                                                //
    // ------------------------------------------------------------------ //

    private static List<String> extractStrings(String js) {
        Set<String>  seen   = new LinkedHashSet<>();
        List<String> result = new ArrayList<>();
        // Match single and double quoted strings, skip very short ones
        Pattern p = Pattern.compile("['\"]([^'\"\\\\]{2,})['\"]");
        Matcher m = p.matcher(js);
        while (m.find()) {
            String s = m.group(1);
            if (seen.add(s)) result.add(s);
        }
        return result;
    }

    // ------------------------------------------------------------------ //
    //  03 Function analysis                                                //
    // ------------------------------------------------------------------ //

    private static List<String> extractFunctions(String js) {
        List<String> names = new ArrayList<>();
        Pattern p = Pattern.compile("function\\s+([A-Za-z_$][\\w$]*)\\s*\\(");
        Matcher m = p.matcher(js);
        while (m.find()) {
            String name = m.group(1);
            if (!names.contains(name)) names.add(name);
        }
        return names;
    }

    // ------------------------------------------------------------------ //
    //  04 Obfuscation detection                                            //
    // ------------------------------------------------------------------ //

    private static boolean isObfuscated(String js) {
        // Unobfuscated GWT has these readable identifiers
        boolean hasReadableProxy    = js.contains("RemoteServiceProxy$ServiceHelper");
        boolean hasReadableCreate   = js.contains("createForClass");
        boolean hasReadableSerializer = js.contains("methodMapNative");
        return !hasReadableProxy && !hasReadableCreate && !hasReadableSerializer;
    }

    // ------------------------------------------------------------------ //
    //  05a Unobfuscated extraction                                         //
    // ------------------------------------------------------------------ //

    private static List<RpcService> extractServicesUnobf(String js) {
        List<RpcService> services = new ArrayList<>();
        Set<String>      seen     = new LinkedHashSet<>();

        // Find Proxy class names e.g. UserService_Proxy
        Matcher pm = PROXY_CLASS.matcher(js);
        while (pm.find()) {
            String proxyClass = pm.group(1); // e.g. "UserService_Proxy"
            // Convert to FQN by looking for createForClass with this class name
            String simpleName = proxyClass.replace("_Proxy", "");
            String fqn        = findFqnForClass(js, simpleName);
            if (fqn.isEmpty()) fqn = simpleName; // fallback

            // Find relative URL — look for RemoteServiceProxy.call near this function
            String relUrl = findRelativeUrl(js, proxyClass);

            if (seen.add(fqn)) services.add(new RpcService(fqn, relUrl));
        }
        return services;
    }

    private static String findFqnForClass(String js, String simpleName) {
        // createForClass('com.lab.client', 'UserService_Proxy', N)
        // → fqn = com.lab.client.UserService
        Matcher m = CREATE_FOR_CLASS.matcher(js);
        while (m.find()) {
            String pkg   = m.group(1); // com.lab.client
            String klass = m.group(2); // UserService_Proxy
            if (klass.startsWith(simpleName) || simpleName.startsWith(klass.replace("_Proxy", ""))) {
                return pkg + "." + klass.replace("_Proxy", "");
            }
        }
        return "";
    }

    private static String findRelativeUrl(String js, String proxyClass) {
        // Look for the function body of the Proxy constructor
        int idx = js.indexOf("function " + proxyClass + "(");
        if (idx < 0) return "";
        // Search forward for a URL string like '/lab/userService'
        String snippet = js.substring(idx, Math.min(idx + 500, js.length()));
        Matcher m = Pattern.compile("['\"]([/][A-Za-z0-9/_\\-.]+)['\"]").matcher(snippet);
        while (m.find()) {
            String url = m.group(1);
            if (url.length() > 1 && !url.endsWith(".js") && !url.endsWith(".css")) return url;
        }
        return "";
    }

    private static List<RpcMethod> extractMethodsUnobf(String js, List<RpcService> services) {
        List<RpcMethod> methods = new ArrayList<>();

        // Find stub functions: function $methodName(this$static, ...)
        Matcher sm = STUB_FUNC.matcher(js);
        while (sm.find()) {
            String methodName = sm.group(1);
            // Skip internal GWT methods
            if (methodName.startsWith("clinit") || methodName.startsWith("init")
                    || methodName.equals("start") || methodName.equals("finish")) continue;

            // Find this function's body (between { and matching })
            int funcStart = sm.start();
            String body   = extractFunctionBody(js, funcStart);

            // Extract param types from $addString(streamWriter, 'type/hash')
            List<String> params = new ArrayList<>();
            Matcher pm = STUB_PARAM.matcher(body);
            Set<String> seenParams = new LinkedHashSet<>();
            while (pm.find()) {
                String t = pm.group(1);
                // Skip plain strings like username, password values
                if (t.contains(".") && seenParams.add(t)) params.add(t);
            }

            // Also check RemoteServiceProxy$ServiceHelper for method name confirmation
            Matcher hm = SVC_HELPER.matcher(body);
            if (hm.find()) {
                methodName = hm.group(1); // use the string from ServiceHelper as authoritative
            }

            String service = services.isEmpty() ? "" : services.get(0).fqn();
            methods.add(new RpcMethod(service, methodName, params));
        }
        return methods;
    }

    private static String extractFunctionBody(String js, int funcStart) {
        int depth = 0;
        int start = js.indexOf('{', funcStart);
        if (start < 0) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = start; i < js.length() && i < start + 5000; i++) {
            char c = js.charAt(i);
            sb.append(c);
            if (c == '{') depth++;
            else if (c == '}') { depth--; if (depth == 0) break; }
        }
        return sb.toString();
    }

    private static List<String> extractTypesUnobf(String js) {
        List<String> types = new ArrayList<>();
        Set<String>  seen  = new LinkedHashSet<>();

        // From TypeSerializer: result['com.example.Foo/123456'] = [...]
        Matcher m = TYPE_SERIALIZER.matcher(js);
        while (m.find()) {
            String t = m.group(1);
            if (seen.add(t)) types.add(t);
        }

        // Also from $addString calls
        Matcher am = ADD_STRING.matcher(js);
        while (am.find()) {
            String t = am.group(1);
            if (t.contains(".") && t.contains("/") && seen.add(t)) types.add(t);
        }
        return types;
    }

    private static List<String> extractEndpointsUnobf(String js) {
        List<String> endpoints = new ArrayList<>();
        Set<String>  seen      = new LinkedHashSet<>();
        Matcher m = URL_STRING.matcher(js);
        while (m.find()) {
            String url = m.group(1);
            if (url.length() > 1 && !url.endsWith(".js") && !url.endsWith(".css")
                    && !url.contains("..") && seen.add(url)) {
                endpoints.add(url);
            }
        }
        return endpoints;
    }

    // ------------------------------------------------------------------ //
    //  05b Obfuscated extraction (best-effort)                            //
    // ------------------------------------------------------------------ //

    private static List<RpcService> extractServicesObf(List<String> strings) {
        List<RpcService> services = new ArrayList<>();
        Set<String>      seen     = new LinkedHashSet<>();
        for (String s : strings) {
            String clean = s.contains("/") ? s.substring(0, s.indexOf('/')) : s;
            if (clean.matches("(?:[a-z][a-z0-9_]*\\.)+[A-Z][A-Za-z0-9_$]*")
                    && SERVICE_SUFFIX.matcher(clean).find()
                    && !clean.endsWith("Async")
                    && seen.add(clean)) {
                services.add(new RpcService(clean, ""));
            }
        }
        return services;
    }

    private static List<String> extractTypesObf(List<String> strings) {
        List<String> types = new ArrayList<>();
        Set<String>  seen  = new LinkedHashSet<>();
        for (String s : strings) {
            if (s.matches("(?:[a-z][a-z0-9_]*\\.)+[A-Z][A-Za-z0-9_$]*(?:/\\d+)?")
                    && !s.startsWith("com.google.gwt")
                    && !s.startsWith("java.")
                    && seen.add(s)) {
                types.add(s);
            }
        }
        return types;
    }

    private static List<String> extractEndpointsObf(String js, List<String> strings) {
        List<String> endpoints = new ArrayList<>();
        Set<String>  seen      = new LinkedHashSet<>();
        for (String s : strings) {
            if (s.startsWith("/") && s.length() > 1
                    && !s.endsWith(".js") && !s.endsWith(".css")
                    && s.matches("/[A-Za-z0-9/_\\-.]+")
                    && seen.add(s)) {
                endpoints.add(s);
            }
        }
        return endpoints;
    }

    // ------------------------------------------------------------------ //
    //  Report builder                                                      //
    // ------------------------------------------------------------------ //

    private static String buildReport(String sourceUrl, boolean obfuscated,
                                       List<RpcService> services,
                                       List<RpcMethod>  methods,
                                       List<String>     types,
                                       List<String>     endpoints) {
        StringBuilder sb = new StringBuilder();
        sb.append("GWT-RPC Cache.js Analysis Report\n");
        sb.append("=================================\n");
        sb.append("Source:      ").append(sourceUrl).append("\n");
        sb.append("Mode:        ").append(obfuscated ? "OBFUSCATED (best-effort)" : "UNOBFUSCATED (full)").append("\n\n");

        sb.append("SERVICES (").append(services.size()).append(")\n");
        sb.append("---------\n");
        for (var s : services) sb.append("  ").append(s).append("\n");

        sb.append("\nMETHODS (").append(methods.size()).append(")\n");
        sb.append("--------\n");
        for (var m : methods) {
            sb.append("  [").append(m.service()).append("]\n");
            sb.append("    ").append(m.methodName()).append("(");
            sb.append(String.join(", ", m.paramTypes())).append(")\n");
        }

        sb.append("\nTYPES / SERIALIZABLE CLASSES (").append(types.size()).append(")\n");
        sb.append("-----------------------------\n");
        for (var t : types) sb.append("  ").append(t).append("\n");

        sb.append("\nENDPOINTS (").append(endpoints.size()).append(")\n");
        sb.append("----------\n");
        for (var e : endpoints) sb.append("  ").append(e).append("\n");

        sb.append("\nNOTES\n-----\n");
        if (obfuscated) {
            sb.append("  File is obfuscated — method names not recoverable from JS.\n");
            sb.append("  Use RPC Map (live) tab to discover methods from actual traffic.\n");
        } else {
            sb.append("  Types with /hash (e.g. com.lab.shared.User/663098260):\n");
            sb.append("  GWT server validates these hashes during deserialization.\n");
            sb.append("  Use exact type/hash strings as payloads in Intruder.\n");
        }
        return sb.toString();
    }

    // ------------------------------------------------------------------ //
    //  Request skeleton builder (unchanged)                               //
    // ------------------------------------------------------------------ //

    public static String buildRequestSkeleton(String host, String serviceUrl,
                                               String serviceFqn, String methodName,
                                               List<String> paramTypes, boolean https) {
        int paramCount = paramTypes.size();
        int tableSize  = 4 + paramCount;

        StringBuilder payload = new StringBuilder();
        payload.append("7|0|").append(tableSize).append("|");
        payload.append(host).append("/|");
        payload.append("__POLICY_HASH__|");
        payload.append(serviceFqn).append("|");
        payload.append(methodName).append("|");
        for (String pt : paramTypes) payload.append(pt).append("|");
        payload.append(paramCount).append("|");
        for (int i = 1; i <= paramCount; i++) payload.append(i).append("|");

        String scheme  = https ? "https" : "http";
        int    bodyLen = payload.length();

        return "POST " + serviceUrl + " HTTP/1.1\r\n" +
               "Host: " + host + "\r\n" +
               "Content-Type: text/x-gwt-rpc; charset=utf-8\r\n" +
               "X-GWT-Permutation: __PERMUTATION__\r\n" +
               "X-GWT-Module-Base: " + scheme + "://" + host + "/\r\n" +
               "Content-Length: " + bodyLen + "\r\n" +
               "Connection: close\r\n" +
               "\r\n" +
               payload;
    }
}
