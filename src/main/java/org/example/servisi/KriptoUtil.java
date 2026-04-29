package org.example.servisi;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.*;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.*;
import java.util.Base64;
import java.util.Date;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.FileOutputStream;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.Enumeration;

public class KriptoUtil {
    public static final String CA_KEYSTORE_PUTANJA = "data/certs/RootCA.p12";
    public static final String CA_CRT_PUTANJA = "data/certs/RootCA.crt";
    public static final String CA_LOZINKA = "rootSifra123"; // Lozinka za zaštitu CA ključa
    private static final String FOLDER_CRL = "data/crl";
    private static final String CRL_GLASACI = FOLDER_CRL + "/voter.crl";
    private static final String CRL_ORG = FOLDER_CRL + "/org.crl";
    private static final String HMAC_TAJNI_KLJUC = "MojaSuperTajnaSifraZaIzbore123";

    public static void inicijalizujRootCA() {
        try {
            File folder = new File("data/certs");
            if (!folder.exists()) folder.mkdirs();

            // 1. GENERIŠEMO ROOT CA (ako ne postoji)
            File rootFile = new File("data/certs/RootCA.p12");
            if (!rootFile.exists()) {
                System.out.println("Generišem Root CA...");
                KeyPair rootKeys = generisiKljuceve();
                // Root je samopotpisan
                X509Certificate rootCert = generisiSelfSignedCert(rootKeys, "RootCA");
                sacuvajUPKCS12(rootKeys, rootCert, rootCert, "rootlozinka", "data/certs/RootCA.p12");
                System.out.println("Root CA kreiran.");
            }

            // Učitamo Root CA jer nam treba za potpisivanje podređenih
            Object[] rootData = ucitajCAizFajla("data/certs/RootCA.p12", "rootlozinka");
            PrivateKey rootPrivatni = (PrivateKey) rootData[0];
            X509Certificate rootCert = (X509Certificate) rootData[1];

            // 2. GENERIŠEMO GLASAČKI CA (Subordinate CA)
            File voterCAFile = new File("data/certs/VoterCA.p12");
            if (!voterCAFile.exists()) {
                System.out.println("Generišem Glasački CA...");
                KeyPair voterCAKeys = generisiKljuceve();
                // Root potpisuje Glasački CA
                X509Certificate voterCACert = generisiSubordinateCA(voterCAKeys, "GlasackiCA", rootPrivatni, rootCert);
                sacuvajUPKCS12(voterCAKeys, voterCACert, rootCert, "votercalozinka", "data/certs/VoterCA.p12");
                System.out.println("Glasački CA kreiran.");
            }

            // 3. GENERIŠEMO ORGANIZACIONI CA (Subordinate CA)
            File orgCAFile = new File("data/certs/OrgCA.p12");
            if (!orgCAFile.exists()) {
                System.out.println("Generišem Organizacioni CA...");
                KeyPair orgCAKeys = generisiKljuceve();
                // Root potpisuje Organizacioni CA
                X509Certificate orgCACert = generisiSubordinateCA(orgCAKeys, "OrganizacioniCA", rootPrivatni, rootCert);
                sacuvajUPKCS12(orgCAKeys, orgCACert, rootCert, "orgcalozinka", "data/certs/OrgCA.p12");
                System.out.println("Organizacioni CA kreiran.");
            }

        } catch (Exception e) {
            System.out.println("Greška pri inicijalizaciji CA hijerarhije: " + e.getMessage());
        }
    }
    //SAMOPOTPISANI SERIFIKAT ZA CACERT
    public static X509Certificate generisiSelfSignedCert(KeyPair keys, String naziv) throws Exception {
        X500Name subject = new X500Name("CN=" + naziv);
        BigInteger serial = BigInteger.valueOf(System.currentTimeMillis());

        // Root CA traje 10 godina
        Date start = new Date();
        Date end = new Date(start.getTime() + (365L * 24 * 60 * 60 * 1000 * 10));

        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                subject, serial, start, end, subject, keys.getPublic()
        );

        // 1. BasicConstraints(true) znači da je ovo CA i smije potpisivati druge!
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));

        // 2. KeyUsage definiše za šta se ključ smije koristiti
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(
                KeyUsage.digitalSignature | KeyUsage.keyCertSign | KeyUsage.cRLSign));

        // Potpisujemo SAMI SEBE svojim privatnim ključem
        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSAEncryption").build(keys.getPrivate());
        return new JcaX509CertificateConverter().setProvider("BC").getCertificate(builder.build(signer));
    }
    public static Object[] ucitajCAizFajla(String putanja, String lozinka) throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");

        try (FileInputStream fis = new FileInputStream(putanja)) {
            // Otključavamo sef lozinkom
            keyStore.load(fis, lozinka.toCharArray());
        }

        // Prolazimo kroz sve elemente u sefu
        Enumeration<String> aliases = keyStore.aliases();
        if (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();

            // Izvlačimo privatni ključ
            PrivateKey privateKey = (PrivateKey) keyStore.getKey(alias, lozinka.toCharArray());

            // Izvlačimo X509 Sertifikat
            X509Certificate cert = (X509Certificate) keyStore.getCertificate(alias);

            // Vraćamo ih kao niz od dva elementa
            return new Object[]{privateKey, cert};
        }

        throw new Exception("Keystore na putanji " + putanja + " je prazan!");
    }
    private static X509Certificate generisiSubordinateCA(KeyPair keys, String naziv, PrivateKey issuerPriv, X509Certificate issuerCert) throws Exception {
        X500Name subject = new X500Name("CN=" + naziv);
        BigInteger serial = BigInteger.valueOf(System.currentTimeMillis());
        Date start = new Date();
        Date end = new Date(start.getTime() + (365L * 24 * 60 * 60 * 1000 * 5)); // 5 godina

        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                issuerCert, serial, start, end, subject, keys.getPublic()
        );

        // Moze da potpisuje druge
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));


        builder.addExtension(Extension.keyUsage, true, new KeyUsage(
                KeyUsage.digitalSignature | KeyUsage.keyCertSign | KeyUsage.cRLSign));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSAEncryption").build(issuerPriv);
        return new JcaX509CertificateConverter().setProvider("BC").getCertificate(builder.build(signer));
    }

    public static KeyPair generisiKljuceve() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);
        return keyGen.generateKeyPair();
    }

    // 2. generisanje korisnickih sertifikata
    public static X509Certificate generisiPotpisanSertifikat(KeyPair korisnikKljucevi, String korisnickoIme, PrivateKey caPrivatniKljuc, X509Certificate caSertifikat) throws Exception {

        // 1. Subject je korisnik koji se registruje
        X500Name subject = new X500Name("CN=" + korisnickoIme + ", O=EVotingSistem, C=BA");

        // 2. Issuer je CA
        X500Name issuer = new JcaX509CertificateHolder(caSertifikat).getSubject();

        BigInteger serijskiBroj = BigInteger.valueOf(System.currentTimeMillis());
        Date vaziOd = new Date();
        Date vaziDo = new Date(System.currentTimeMillis() + 365L * 24 * 60 * 60 * 1000); // 1 godina

        // Builder: Izdavač je CA, Vlasnik je Korisnik, a ubacujemo KORISNIKOV javni ključ
        JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                issuer, serijskiBroj, vaziOd, vaziDo, subject, korisnikKljucevi.getPublic()
        );

        // 1. Kažemo da ovo NIJE CA tijelo
        certBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));

        // 2. Dozvoljavamo samo digitalno potpisivanje (digitalSignature)
        // i sprečavamo odricanje od potpisa (nonRepudiation)
        certBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature | KeyUsage.nonRepudiation));

        // Potpisujemo PRIVATNIM KLJUČEM CA TIJELA!
        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSAEncryption")
                .setProvider("BC")
                .build(caPrivatniKljuc);

        X509CertificateHolder certHolder = certBuilder.build(signer);

        return new JcaX509CertificateConverter()
                .setProvider("BC")
                .getCertificate(certHolder);
    }

    public static void sacuvajUPKCS12(KeyPair parKljuceva, X509Certificate korisnickiCert, X509Certificate caCert, String lozinka, String putanja) throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");

        // Inicijalizujemo prazan sef
        keyStore.load(null, null);

        // PAMETNO KREIRANJE LANCA
        Certificate[] lanacSertifikata;

        if (korisnickiCert.equals(caCert)) {
            // 1. Ako je u pitanju Root CA, lanac ima samo jedan element
            lanacSertifikata = new Certificate[]{korisnickiCert};
        } else {
            // 2. Ako je u pitanju korisnik ili podređeni CA, lanac ima dva elementa
            lanacSertifikata = new Certificate[]{korisnickiCert, caCert};
        }

        // Ubacujemo privatni ključ i lanac sertifikata u sef
        keyStore.setKeyEntry("mojKljuc", parKljuceva.getPrivate(), lozinka.toCharArray(), lanacSertifikata);

        // Snimamo sef na disk
        try (FileOutputStream fos = new FileOutputStream(putanja)) {
            keyStore.store(fos, lozinka.toCharArray());
        }
    }
    public static boolean provjeriLozinkuZaP12(String putanja, String lozinka) {
        try {
            KeyStore keyStore = KeyStore.getInstance("PKCS12");


            try (FileInputStream fis = new FileInputStream(putanja)) {

                // 3. POKUŠAJ OTKLJUČAVANJA:
                keyStore.load(fis, lozinka.toCharArray());
            }

            return true;

        } catch (Exception e) {
            return false;
        }
    }
    public static boolean validirajSertifikat(String putanja, String lozinka, String tip, String ocekivaniUser) {
        try {
            Object[] data = ucitajCAizFajla(putanja, lozinka);
            X509Certificate cert = (X509Certificate) data[1];

            // 1. Provjera vremenske validnosti
            cert.checkValidity();

            // 2. Provjera pripadnosti
            String cn = cert.getSubjectX500Principal().getName();
            if (!cn.contains("CN=" + ocekivaniUser)) {
                System.out.println("Sertifikat ne pripada ovom korisniku!");
                return false;
            }

            // 3. Provjera izdavača
            String issuer = cert.getIssuerX500Principal().getName();
            if (tip.equals("GLASAC") && !issuer.contains("GlasackiCA")) return false;
            if (tip.equals("ORGANIZATOR") && !issuer.contains("OrganizacioniCA")) return false;

            return true;
        } catch (Exception e) {
            System.out.println("Sertifikat nije validan: " + e.getMessage());
            return false;
        }
    }

    public static void dodajUCRL(String putanja, String tip) {
        try {
            String crlFajl = tip.equals("GLASAC") ? CRL_GLASACI : CRL_ORG;
            try (PrintWriter out = new PrintWriter(new BufferedWriter(new FileWriter(crlFajl, true)))) {
                out.println(putanja); // Upisujemo putanju kao identifikator povučenog sertifikata
            }
        } catch (IOException e) {
            e.printStackTrace();
        }
    }
    // Provjerava da li je sertifikat na listi povučenih
    public static boolean jeLiPovucen(String putanja, String tip) {
        String crlFajl = tip.equals("GLASAC") ? CRL_GLASACI : CRL_ORG;
        File f = new File(crlFajl);
        if (!f.exists()) return false;

        try (BufferedReader br = new BufferedReader(new FileReader(f))) {
            String povucenaPutanja;
            while ((povucenaPutanja = br.readLine()) != null) {
                if (povucenaPutanja.equals(putanja)) return true;
            }
        } catch (IOException e) { e.printStackTrace(); }
        return false;
    }

    //MEOTODE ZA GLASACKE LISTICE

    public static String generisiHMAC(String podaci) {
        try {
            Mac sha256_HMAC = Mac.getInstance("HmacSHA256");
            SecretKeySpec secret_key = new SecretKeySpec(HMAC_TAJNI_KLJUC.getBytes(), "HmacSHA256");
            sha256_HMAC.init(secret_key);

            byte[] hash = sha256_HMAC.doFinal(podaci.getBytes());
            return Base64.getEncoder().encodeToString(hash);
        } catch (Exception e) {
            throw new RuntimeException("Greška pri generisanju HMAC-a", e);
        }
    }
    public static SecretKey generisiAESKljuc() throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256);
        return keyGen.generateKey();
    }

    // Enkriptuje tekst pomoću AES ključa
    public static byte[] enkriptujSimetricno(String tekst, SecretKey kljuc) throws Exception {
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, kljuc);
        return cipher.doFinal(tekst.getBytes());
    }

    // Enkriptuje AES ključ pomoću javnog ključa Organizatora
    public static byte[] enkriptujKljucAsimetricno(SecretKey aesKljuc, PublicKey javniKljucOrg) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA");
        cipher.init(Cipher.ENCRYPT_MODE, javniKljucOrg);
        return cipher.doFinal(aesKljuc.getEncoded());
    }

    // Pomoćna metoda za SHA-256 (Potvrda za glasača)
    public static String generisiHashPotvrde(byte[] podaci) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(podaci);
        return Base64.getEncoder().encodeToString(hash);
    }

    public static byte[] digitalniPotpis(byte[] podaciZaPotpis, PrivateKey privatniKljucGlasaca) throws Exception {
        //Inicijalizacija algoritma za potpisivanje
        Signature potpisivac = Signature.getInstance("SHA256withRSA");

        //Dajemo mu privatni ključ osobe koja potpisuje
        potpisivac.initSign(privatniKljucGlasaca);

        //Ubacujemo podatke na koje želimo staviti "pečat"
        potpisivac.update(podaciZaPotpis);

        //Generišemo potpis i vraćamo ga kao niz bajtova
        return potpisivac.sign();
    }

    public static Object[] ucitajKorisnikaIzP12(String putanja, String lozinka) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12", "BC");
        ks.load(new FileInputStream(putanja), lozinka.toCharArray());

        PrivateKey privatniKljuc = null;
        java.security.cert.Certificate sertifikat = null;

        // Prolazimo kroz sve elemente u .p12 sefu
        java.util.Enumeration<String> aliases = ks.aliases();
        while (aliases.hasMoreElements()) {
            String trenutniAlias = aliases.nextElement();

            // Provjeravamo da li ovaj alias sadrži ključ (a ne samo obični sertifikat)
            if (ks.isKeyEntry(trenutniAlias)) {
                privatniKljuc = (PrivateKey) ks.getKey(trenutniAlias, lozinka.toCharArray());
                sertifikat = ks.getCertificate(trenutniAlias);
                break;
            }
        }

        // Sigurnosna provjera da znamo odmah ako nešto fali
        if (privatniKljuc == null) {
            throw new Exception("Nije pronađen privatni ključ u fajlu: " + putanja);
        }

        return new Object[]{privatniKljuc, sertifikat};
    }
    public static SecretKey dekriptujKljucAsimetricno(byte[] enkriptovaniKljuc, PrivateKey privatniKljuc) throws Exception {
        Cipher rsaCipher = Cipher.getInstance("RSA");
        rsaCipher.init(Cipher.DECRYPT_MODE, privatniKljuc);
        byte[] dekriptovaniBajtovi = rsaCipher.doFinal(enkriptovaniKljuc);

        // Pretvaramo otključane bajtove nazad u AES SecretKey objekat
        return new SecretKeySpec(dekriptovaniBajtovi, 0, dekriptovaniBajtovi.length, "AES");
    }

    // Metoda koja koristi taj AES ključ da otključa stvarni glas
    public static String dekriptujSimetricno(byte[] enkriptovaniGlas, SecretKey aesKljuc) throws Exception {
        Cipher aesCipher = Cipher.getInstance("AES");
        aesCipher.init(Cipher.DECRYPT_MODE, aesKljuc);
        byte[] dekriptovaniBajtovi = aesCipher.doFinal(enkriptovaniGlas);

        return new String(dekriptovaniBajtovi);
    }
    // Metoda za čuvanje javnog sertifikata bez lozinke
    public static void sacuvajSertifikatKaoCRT(X509Certificate sertifikat, String putanjaDoFajla) throws Exception {
        FileOutputStream fos = new FileOutputStream(putanjaDoFajla);
        fos.write(sertifikat.getEncoded());
        fos.close();
    }

    // Metoda za učitavanje javnog ključa iz .crt fajla
    public static PublicKey ucitajJavniKljucIzSertifikata(String putanjaDoFajla) throws Exception {
        FileInputStream fis = new FileInputStream(putanjaDoFajla);
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate sertifikat = (X509Certificate) cf.generateCertificate(fis);
        fis.close();
        return sertifikat.getPublicKey();
    }
}