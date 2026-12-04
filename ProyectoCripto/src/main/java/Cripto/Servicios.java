package Cripto;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import java.io.*;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.util.List;
import java.util.Map;

public class Servicios {

    // Resultado de abrir un archivo
    public static class Abierto {
        public final String nombre;
        public final byte[] contenido;
        public Abierto(String nombre, byte[] contenido) {
            this.nombre = nombre;
            this.contenido = contenido;
        }
    }

    private final AlmacenLlaves llaves;

    public Servicios(AlmacenLlaves llaves) {
        this.llaves = llaves;
    }

    //  GENERAR LLAVES
    public void generarLlaves(String id) throws Exception {
        KeyPair firma = CriptoUtil.generarRSA();
        KeyPair cifrado = CriptoUtil.generarRSA();
        llaves.guardar(id, firma, cifrado);
    }

    // CIFRAR
    // AES-256-CTR al contenido y RSA-OAEP a la clave AES
    public byte[] cifrar(byte[] plano, String nombreArchivo, List<String> destinatarios) throws Exception {
        SecretKey aes = CriptoUtil.generarAES();
        byte[] iv = CriptoUtil.iv();
        byte[] cifrado = CriptoUtil.aesCtr(Cipher.ENCRYPT_MODE, aes, iv, plano);
        byte[] hash = CriptoUtil.sha256(plano);

        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bos);
        out.writeUTF(nombreArchivo);
        escribir(out, iv);
        escribir(out, hash);
        escribir(out, cifrado);
        out.writeInt(destinatarios.size());
        for (String d : destinatarios) {
            out.writeUTF(d);
            escribir(out, CriptoUtil.envolverClave(aes, llaves.publicaCifrado(d)));
        }
        out.flush();
        return bos.toByteArray();
    }

    // FIRMAR
    // Firma el contenedor completo con RSA-PSS
    public byte[] firmar(byte[] contenedor, String firmanteId) throws Exception {
        return CriptoUtil.firmar(contenedor, llaves.privadaFirma(firmanteId));
    }

    // DESCIFRAR Y AUTENTICAR
    public Abierto descifrarYAutenticar(byte[] contenedor, String receptorId,
                                        Map<String, byte[]> firmas) throws Exception {
        // a) Autenticar, la clave pública sale de la bd
        for (Map.Entry<String, byte[]> f : firmas.entrySet()) {
            PublicKey pub = llaves.publicaFirma(f.getKey());
            if (!CriptoUtil.verificar(contenedor, f.getValue(), pub))
                throw new SecurityException("Firma INVÁLIDA de '" + f.getKey()
                        + "': el archivo fue alterado o no es suyo");
        }

        // Leer el contenedor
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(contenedor));
        String nombre = in.readUTF();
        byte[] iv = leer(in);
        byte[] hash = leer(in);
        byte[] cifrado = leer(in);
        byte[] envuelta = null;
        int n = in.readInt();
        for (int i = 0; i < n; i++) {
            String id = in.readUTF();
            byte[] k = leer(in);
            if (id.equals(receptorId)) envuelta = k;
        }
        if (envuelta == null)
            throw new SecurityException("'" + receptorId + "' NO es destinatario de este archivo");

        // Descifrar y comprobar el hash
        SecretKey aes = CriptoUtil.desenvolverClave(envuelta, llaves.privadaCifrado(receptorId));
        byte[] plano = CriptoUtil.aesCtr(Cipher.DECRYPT_MODE, aes, iv, cifrado);
        if (!MessageDigest.isEqual(CriptoUtil.sha256(plano), hash))
            throw new SecurityException("El SHA-256 no coincide con el contenido descifrado");

        return new Abierto(nombre, plano);
    }

    // ================= Utilidades =================
    private static void escribir(DataOutputStream out, byte[] d) throws IOException {
        out.writeInt(d.length);
        out.write(d);
    }

    private static byte[] leer(DataInputStream in) throws IOException {
        byte[] d = new byte[in.readInt()];
        in.readFully(d);
        return d;
    }
}