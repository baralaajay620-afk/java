/**
 * SAST Test File 2 — Command Injection + XXE + Insecure Deserialization
 * Vulnerabilities: CWE-78, CWE-611, CWE-502, CWE-918
 */

import java.io.*;
import java.net.*;
import java.util.*;
import javax.xml.parsers.*;
import org.xml.sax.InputSource;
import org.w3c.dom.*;
import java.lang.Runtime;

public class VulnerableService {

    // CWE-798: Hardcoded credentials
    private static final String ADMIN_PASSWORD = "admin@1234";
    private static final String DB_CONN_STRING = "jdbc:mysql://prod-db:3306/app?user=root&password=rootpass";

    // CWE-78: Command Injection via Runtime.exec with user input
    public static String pingHost(String hostname) throws Exception {
        String command = "ping -c 4 " + hostname;
        Runtime rt = Runtime.getRuntime();
        Process proc = rt.exec(command);

        BufferedReader stdInput = new BufferedReader(new InputStreamReader(proc.getInputStream()));
        StringBuilder output = new StringBuilder();
        String line;
        while ((line = stdInput.readLine()) != null) {
            output.append(line).append("\n");
        }
        return output.toString();
    }

    // CWE-78: Command Injection via ProcessBuilder
    public static String convertFile(String inputFile, String outputFormat) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(
            "convert", inputFile, "-format", outputFormat, inputFile + "." + outputFormat
        );
        // Unsanitized shell expansion via bash -c
        ProcessBuilder pb2 = new ProcessBuilder("bash", "-c",
            "convert " + inputFile + " output." + outputFormat);
        pb2.start();

        Process p = pb.start();
        p.waitFor();
        return "Converted: " + inputFile;
    }

    // CWE-78: OS command injection via exec array with shell
    public static void scanDirectory(String userPath) throws Exception {
        String[] cmd = {"/bin/sh", "-c", "ls -la " + userPath};
        Runtime.getRuntime().exec(cmd);
    }

    // CWE-611: XML External Entity (XXE) Injection
    public static String parseUserXml(String xmlContent) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        // NOT disabling external entities — XXE vulnerable
        DocumentBuilder db = dbf.newDocumentBuilder();
        InputSource is = new InputSource(new StringReader(xmlContent));
        Document doc = db.parse(is);
        return doc.getDocumentElement().getNodeName();
    }

    // CWE-611: XXE via SAXParser
    public static void processXmlStream(InputStream xmlStream) throws Exception {
        SAXParserFactory spf = SAXParserFactory.newInstance();
        SAXParser sp = spf.newSAXParser();
        // External entities enabled by default — XXE vulnerable
        sp.parse(xmlStream, new org.xml.sax.helpers.DefaultHandler());
    }

    // CWE-502: Insecure Deserialization
    public static Object deserializeObject(byte[] data) throws Exception {
        ByteArrayInputStream bis = new ByteArrayInputStream(data);
        ObjectInputStream ois = new ObjectInputStream(bis);
        return ois.readObject();  // Arbitrary deserialization
    }

    // CWE-502: Deserialize from user-supplied base64
    public static Object deserializeFromBase64(String base64Data) throws Exception {
        byte[] data = Base64.getDecoder().decode(base64Data);
        return deserializeObject(data);
    }

    // CWE-918: Server-Side Request Forgery (SSRF)
    public static String fetchUrl(String userSuppliedUrl) throws Exception {
        URL url = new URL(userSuppliedUrl);  // No validation — can hit internal services
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setRequestMethod("GET");

        BufferedReader in = new BufferedReader(new InputStreamReader(conn.getInputStream()));
        StringBuilder result = new StringBuilder();
        String line;
        while ((line = in.readLine()) != null) {
            result.append(line);
        }
        return result.toString();
    }

    // CWE-918: SSRF via image proxy endpoint
    public static byte[] proxyImage(String imageUrl) throws Exception {
        URL url = new URL(imageUrl);
        InputStream stream = url.openStream();  // SSRF — no allowlist check
        return stream.readAllBytes();
    }

    // CWE-78: Command injection in backup utility
    public static void backupDatabase(String dbName, String outputPath) throws Exception {
        String cmd = "mysqldump -u root -p" + ADMIN_PASSWORD + " " + dbName + " > " + outputPath;
        Runtime.getRuntime().exec(new String[]{"bash", "-c", cmd});
    }

    // CWE-22: Path Traversal in file read
    public static String readConfigFile(String filename) throws Exception {
        String basePath = "/opt/app/configs/";
        FileReader fr = new FileReader(basePath + filename);  // No canonicalization
        BufferedReader br = new BufferedReader(fr);
        StringBuilder sb = new StringBuilder();
        String line;
        while ((line = br.readLine()) != null) {
            sb.append(line).append("\n");
        }
        return sb.toString();
    }

    // CWE-327: Weak cryptography
    public static String hashPassword(String password) throws Exception {
        java.security.MessageDigest md = java.security.MessageDigest.getInstance("MD5");
        byte[] hash = md.digest(password.getBytes());
        return Base64.getEncoder().encodeToString(hash);
    }

    public static void main(String[] args) throws Exception {
        // Demo calls with unsanitized input
        System.out.println(pingHost("8.8.8.8; cat /etc/passwd"));
        System.out.println(fetchUrl("http://169.254.169.254/latest/meta-data/"));
        String xmlPayload = "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><foo>&xxe;</foo>";
        System.out.println(parseUserXml(xmlPayload));
    }
}
