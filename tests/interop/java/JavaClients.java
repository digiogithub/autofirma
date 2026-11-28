// Drives the official Java triphase and batch clients (from autofirma.jar) against a server.
// Usage: java -cp autofirma.jar JavaClients.java <baseUrl> <p12> <password> <outDir> <pdf> <xml> <batchFileRef>
import java.io.FileInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.util.Base64;
import java.util.Collections;
import java.util.Properties;

public class JavaClients {
    public static void main(String[] a) throws Exception {
        String base = a[0];
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(new FileInputStream(a[1]), a[2].toCharArray());
        String alias = Collections.list(ks.aliases()).get(0);
        PrivateKey pk = (PrivateKey) ks.getKey(alias, a[2].toCharArray());
        Certificate[] chain = ks.getCertificateChain(alias);
        Path out = Path.of(a[3]);
        Properties p = new Properties();
        p.setProperty("serverUrl", base + "/SignatureService");
        p.setProperty("mode", "implicit");

        byte[] cades = new es.gob.afirma.signers.cadestri.client.AOCAdESTriPhaseSigner()
            .sign("hola triphase".getBytes(), "SHA256withRSA", pk, chain, p);
        Files.write(out.resolve("java-tri.csig"), cades);
        // The Java client removes serverUrl from the Properties it receives: use a fresh copy.
        Properties pc = new Properties();
        pc.setProperty("serverUrl", base + "/SignatureService");
        byte[] cosign = new es.gob.afirma.signers.cadestri.client.AOCAdESTriPhaseSigner()
            .cosign(cades, "SHA512withRSA", pk, chain, pc);
        Files.write(out.resolve("java-tri-co.csig"), cosign);

        Properties pp = new Properties();
        pp.setProperty("serverUrl", base + "/SignatureService");
        byte[] pades = new es.gob.afirma.signers.padestri.client.AOPDFTriPhaseSigner()
            .sign(Files.readAllBytes(Path.of(a[4])), "SHA256withRSA", pk, chain, pp);
        Files.write(out.resolve("java-tri.pdf"), pades);

        Properties px = new Properties();
        px.setProperty("serverUrl", base + "/SignatureService");
        px.setProperty("format", "XAdES Enveloped");
        byte[] xades = new es.gob.afirma.signers.xadestri.client.AOXAdESTriPhaseSigner()
            .sign(Files.readAllBytes(Path.of(a[5])), "SHA256withRSA", pk, chain, px);
        Files.write(out.resolve("java-tri.xsig"), xades);

        String batch = "{\"format\":\"CAdES\",\"algorithm\":\"SHA256\",\"singlesigns\":[{\"id\":\"j1\",\"datareference\":\""
            + a[6] + "\"}]}";
        String result = es.gob.afirma.signers.batch.client.BatchSigner.signJSON(
            Base64.getUrlEncoder().encodeToString(batch.getBytes()), base + "/presign", base + "/postsign", chain, pk);
        Files.writeString(out.resolve("java-batch.json"), result);
        System.out.println("OK");
    }
}
