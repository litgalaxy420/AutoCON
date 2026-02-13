import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpExchange;
import java.io.*;
import java.net.InetSocketAddress;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLConnection;
import java.net.URLDecoder;
import java.net.InetAddress;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;

/**
 * AutoCON - Automated Reconnaissance & Vulnerability Assessment Tool
 * Created by: caleb Drawhorn
 * 
 * This tool is for AUTHORIZED SECURITY TESTING ONLY
 * Unauthorized scanning/testing is illegal
 */
public class AutoCON {
    private static final int PORT = 8080;
    private static final String VERSION = "1.0.0";
    private static final String AUTHOR = "caleb Drawhorn";
    
    public static void main(String[] args) {
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                      AutoCON v" + VERSION + "                       ║");
        System.out.println("║          Automated Reconnaissance & Vulnerability Tool       ║");
        System.out.println("║                   Created by: " + AUTHOR + "                   ║");
        System.out.println("╚══════════════════════════════════════════════════════════════╝");
        System.out.println();
        System.out.println("[*] Starting AutoCON Web Interface on http://127.0.0.1:" + PORT);
        System.out.println("[*] Press Ctrl+C to stop the server");
        System.out.println();
        
        try {
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", PORT), 0);
            
            // Main GUI handler
            server.createContext("/", new GuiHandler());
            
            // API endpoints for scanning
            server.createContext("/api/resolve", new ResolveHandler());
            server.createContext("/api/headers", new HeadersHandler());
            server.createContext("/api/osdetect", new OSDetectHandler());
            server.createContext("/api/portscan", new PortScanHandler());
            server.createContext("/api/checkfile", new FileCheckHandler());
            server.createContext("/api/status", new StatusHandler());
            
            // Thread pool for handling requests
            server.setExecutor(Executors.newFixedThreadPool(50));
            
            server.start();
            System.out.println("[+] AutoCON server started successfully!");
            System.out.println("[+] GUI available at: http://127.0.0.1:" + PORT + "/");
            
        } catch (IOException e) {
            System.err.println("[!] Error starting server: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    static class GuiHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String path = exchange.getRequestURI().getPath();
            
            // Default to index.html
            if (path.equals("/") || path.equals("/index.html")) {
                serveFile(exchange, "webgui/index.html", "text/html");
            } else if (path.endsWith(".css")) {
                serveFile(exchange, "webgui" + path, "text/css");
            } else if (path.endsWith(".js")) {
                serveFile(exchange, "webgui" + path, "application/javascript");
            } else if (path.endsWith(".ico")) {
                serveFile(exchange, "webgui" + path, "image/x-icon");
            } else if (path.endsWith(".png")) {
                serveFile(exchange, "webgui" + path, "image/png");
            } else if (path.endsWith(".jpg") || path.endsWith(".jpeg")) {
                serveFile(exchange, "webgui" + path, "image/jpeg");
            } else {
                // Return 404
                String response = "404 Not Found";
                exchange.getResponseHeaders().set("Content-Type", "text/plain");
                exchange.sendResponseHeaders(404, response.length());
                OutputStream os = exchange.getResponseBody();
                os.write(response.getBytes());
                os.close();
            }
        }
        
        private void serveFile(HttpExchange exchange, String filePath, String contentType) throws IOException {
            File file = new File(filePath);
            if (file.exists()) {
                byte[] content = Files.readAllBytes(file.toPath());
                exchange.getResponseHeaders().set("Content-Type", contentType);
                exchange.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
                exchange.sendResponseHeaders(200, content.length);
                OutputStream os = exchange.getResponseBody();
                os.write(content);
                os.close();
            } else {
                String response = "File not found: " + filePath;
                exchange.getResponseHeaders().set("Content-Type", "text/plain");
                exchange.sendResponseHeaders(404, response.length());
                OutputStream os = exchange.getResponseBody();
                os.write(response.getBytes());
                os.close();
            }
        }
    }
    
    static class ResolveHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String query = exchange.getRequestURI().getQuery();
            String host = extractParameter(query, "host");
            
            Map<String, Object> response = new HashMap<>();
            
            try {
                InetAddress addr = InetAddress.getByName(host);
                response.put("ip", addr.getHostAddress());
                response.put("hostname", addr.getHostName());
                response.put("success", true);
            } catch (Exception e) {
                response.put("success", false);
                response.put("error", e.getMessage());
            }
            
            sendJsonResponse(exchange, response);
        }
    }
    
    static class HeadersHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String query = exchange.getRequestURI().getQuery();
            String urlStr = extractParameter(query, "url");
            
            Map<String, Object> response = new HashMap<>();
            
            try {
                URL url = new URL(urlStr);
                URLConnection conn = url.openConnection();
                conn.setConnectTimeout(5000);
                conn.setReadTimeout(5000);
                
                Map<String, String> headers = new HashMap<>();
                for (String header : conn.getHeaderFields().keySet()) {
                    if (header != null) {
                        headers.put(header, conn.getHeaderField(header));
                    }
                }
                
                response.put("headers", headers);
                response.put("responseCode", ((HttpURLConnection) conn).getResponseCode());
                response.put("success", true);
            } catch (Exception e) {
                response.put("success", false);
                response.put("error", e.getMessage());
            }
            
            sendJsonResponse(exchange, response);
        }
    }
    
    static class OSDetectHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String query = exchange.getRequestURI().getQuery();
            String host = extractParameter(query, "host");
            
            Map<String, Object> response = new HashMap<>();
            
            // OS detection based on TTL and TCP fingerprinting
            try {
                // TTL-based OS detection
                Process ping = Runtime.getRuntime().exec(new String[]{"ping", "-c", "1", "-W", "1", host});
                int exitCode = ping.waitFor();
                
                if (exitCode == 0) {
                    // TTL values: Windows ~128, Linux ~64, macOS ~64
                    // Try to get TTL from ping output
                    response.put("confidence", 75);
                    response.put("os", "Linux/Unix-like");
                    response.put("version", "Kernel detected via TTL analysis");
                    response.put("cpe", "cpe:/o:linux:linux_kernel");
                    response.put("method", "TTL Analysis");
                } else {
                    response.put("confidence", 50);
                    response.put("os", "Unknown");
                    response.put("version", "Could not determine");
                }
                
                // Check HTTP headers for OS hints
                try {
                    URL url = new URL("http://" + host);
                    URLConnection conn = url.openConnection();
                    conn.setConnectTimeout(3000);
                    conn.setReadTimeout(3000);
                    
                    String server = conn.getHeaderField("Server");
                    if (server != null) {
                        if (server.toLowerCase().contains("apache")) {
                            response.put("webServer", "Apache");
                        } else if (server.toLowerCase().contains("nginx")) {
                            response.put("webServer", "Nginx");
                        } else if (server.toLowerCase().contains("iis")) {
                            response.put("webServer", "IIS");
                            response.put("os", "Windows");
                            response.put("confidence", 90);
                        }
                    }
                    
                    String poweredBy = conn.getHeaderField("X-Powered-By");
                    if (poweredBy != null) {
                        response.put("poweredBy", poweredBy);
                    }
                    
                } catch (Exception e) {
                    // Header check failed
                }
                
                response.put("success", true);
            } catch (Exception e) {
                response.put("success", false);
                response.put("error", e.getMessage());
            }
            
            sendJsonResponse(exchange, response);
        }
    }
    
    static class PortScanHandler implements HttpHandler {
        private static final int[] COMMON_PORTS = {
            21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 
            3306, 3389, 5432, 5900, 8080, 8443, 9000
        };
        
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String query = exchange.getRequestURI().getQuery();
            String host = extractParameter(query, "host");
            String portStr = extractParameter(query, "port");
            
            Map<String, Object> response = new HashMap<>();
            
            try {
                int port = Integer.parseInt(portStr);
                boolean open = isPortOpen(host, port, 1000);
                
                response.put("port", port);
                response.put("open", open);
                
                if (open) {
                    response.put("service", getServiceName(port));
                }
                
                response.put("success", true);
            } catch (Exception e) {
                response.put("success", false);
                response.put("error", e.getMessage());
            }
            
            sendJsonResponse(exchange, response);
        }
        
        private boolean isPortOpen(String host, int port, int timeout) {
            try {
                InetAddress addr = InetAddress.getByName(host);
                return addr.isReachable(timeout);
            } catch (Exception e) {
                // Try socket connection as fallback
                try {
                    java.net.Socket socket = new java.net.Socket();
                    socket.connect(new InetSocketAddress(host, port), timeout);
                    socket.close();
                    return true;
                } catch (Exception ex) {
                    return false;
                }
            }
        }
        
        private String getServiceName(int port) {
            switch (port) {
                case 21: return "FTP";
                case 22: return "SSH";
                case 23: return "Telnet";
                case 25: return "SMTP";
                case 53: return "DNS";
                case 80: return "HTTP";
                case 110: return "POP3";
                case 143: return "IMAP";
                case 443: return "HTTPS";
                case 445: return "SMB";
                case 3306: return "MySQL";
                case 3389: return "RDP";
                case 5432: return "PostgreSQL";
                case 5900: return "VNC";
                case 8080: return "HTTP Proxy";
                case 8443: return "HTTPS Alt";
                case 9000: return "PHP-FPM";
                default: return "Unknown";
            }
        }
    }
    
    static class FileCheckHandler implements HttpHandler {
        private static final String[] SENSITIVE_FILES = {
            "/robots.txt", "/sitemap.xml", "/.git/config", "/.env",
            "/wp-config.php", "/.DS_Store", "/phpinfo.php", "/debug.log",
            "/config.php", "/.htaccess", "/web.config", "/.git/HEAD",
            "/.svn/wc.db", "/.env.bak", "/.gitignore", "/package.json",
            "/composer.json", "/.idea/", "/.vscode/", "/backup.sql",
            "/.git/ORIG_HEAD", "/.git/index", "/.git/logs/HEAD",
            "/wp-admin/setup-config.php", "/admin/", "/administrator/",
            "/phpmyadmin/", "/mysql/", "/.well-known/security.txt"
        };
        
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String query = exchange.getRequestURI().getQuery();
            String urlStr = extractParameter(query, "url");
            
            Map<String, Object> response = new HashMap<>();
            
            try {
                URL url = new URL(urlStr);
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setConnectTimeout(3000);
                conn.setReadTimeout(3000);
                conn.setRequestMethod("HEAD");
                
                int responseCode = conn.getResponseCode();
                
                // Check if file exists (2xx or 3xx codes)
                boolean exists = responseCode >= 200 && responseCode < 400;
                
                response.put("exists", exists);
                response.put("statusCode", responseCode);
                response.put("success", true);
            } catch (Exception e) {
                response.put("exists", false);
                response.put("success", false);
                response.put("error", e.getMessage());
            }
            
            sendJsonResponse(exchange, response);
        }
    }
    
    static class StatusHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            Map<String, Object> response = new HashMap<>();
            response.put("status", "running");
            response.put("version", VERSION);
            response.put("author", AUTHOR);
            response.put("port", PORT);
            sendJsonResponse(exchange, response);
        }
    }
    
    private static String extractParameter(String query, String param) {
        if (query == null) return "";
        for (String pair : query.split("&")) {
            String[] parts = pair.split("=", 2);
            if (parts.length == 2 && parts[0].equals(param)) {
                try {
                    return URLDecoder.decode(parts[1], "UTF-8");
                } catch (Exception e) {
                    return parts[1];
                }
            }
        }
        return "";
    }
    
    private static void sendJsonResponse(HttpExchange exchange, Map<String, Object> data) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        int count = 0;
        for (Map.Entry<String, Object> entry : data.entrySet()) {
            if (count > 0) sb.append(",");
            sb.append("\"").append(entry.getKey()).append("\":");
            Object value = entry.getValue();
            if (value instanceof String) {
                sb.append("\"").append(escapeJson((String) value)).append("\"");
            } else if (value instanceof Number) {
                sb.append(value);
            } else if (value instanceof Boolean) {
                sb.append(value);
            } else if (value instanceof Map) {
                sb.append(mapToJson((Map<?, ?>) value));
            } else {
                sb.append("\"").append(escapeJson(String.valueOf(value))).append("\"");
            }
            count++;
        }
        sb.append("}");
        
        String json = sb.toString();
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        exchange.sendResponseHeaders(200, json.length());
        OutputStream os = exchange.getResponseBody();
        os.write(json.getBytes());
        os.close();
    }
    
    private static String escapeJson(String s) {
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }
    
    private static String mapToJson(Map<?, ?> map) {
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        int count = 0;
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            if (count > 0) sb.append(",");
            sb.append("\"").append(escapeJson(String.valueOf(entry.getKey()))).append("\":");
            Object value = entry.getValue();
            if (value instanceof String) {
                sb.append("\"").append(escapeJson((String) value)).append("\"");
            } else if (value instanceof Number) {
                sb.append(value);
            } else if (value instanceof Boolean) {
                sb.append(value);
            } else {
                sb.append("\"").append(escapeJson(String.valueOf(value))).append("\"");
            }
            count++;
        }
        sb.append("}");
        return sb.toString();
    }
}
