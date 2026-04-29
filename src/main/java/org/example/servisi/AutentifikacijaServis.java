package org.example.servisi;

import org.example.model.ObicniKorisnik;
import org.example.model.Korisnik;
import org.example.model.Organizator;

import java.io.*;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Scanner;

public class AutentifikacijaServis {

    private static final String CSV_FAJL = "data/korisnici.csv";

    // Metoda sada vraća Korisnika kako bi main znao ko se registrovao
    public static Korisnik registrujKorisnika(Scanner unos) {
        int odabir;
        do {
            System.out.println("\n--- REGISTRACIJA ---");
            System.out.println("Odaberite tip naloga:");
            System.out.println("1. Glasač (Obični korisnik)");
            System.out.println("2. Organizator");
            System.out.print("Vaš izbor: ");
            odabir = unos.nextInt();
        } while ((odabir != 1) && (odabir != 2));

        unos.nextLine();

        if (odabir == 1) {
            return registrujGlasaca(unos);
        } else {
            return registrujOrganizatora(unos);
        }
    }

    private static Korisnik registrujGlasaca(Scanner unos) {
        String korisnickoIme;
        do{
            System.out.print("Unesite korisnicko ime: ");
            korisnickoIme = unos.nextLine();
        } while(daLiPostojiKorisnik(korisnickoIme));

        System.out.print("Unesite ime: ");
        String ime = unos.nextLine();
        System.out.print("Unesite prezime: ");
        String prezime = unos.nextLine();
        System.out.print("Unesite lozinku: ");
        String lozinka = unos.nextLine();

        // Ovdje generišemo ključeve i sertifikat
        String putanjaDoSertifikata="data/certs/"+korisnickoIme+".p12";
        try {
            //Učitamo GLASAČKI CA (VoterCA)
            Object[] caPodaci = KriptoUtil.ucitajCAizFajla("data/certs/VoterCA.p12", "votercalozinka");
            PrivateKey caPrivatni = (PrivateKey) caPodaci[0];
            X509Certificate caSertifikat = (X509Certificate) caPodaci[1];

            //Generišemo nove ključeve za korisnika
            KeyPair korisnikKljucevi = KriptoUtil.generisiKljuceve();

            // Pravimo sertifikat i potpisujemo ga pomoću CA
            X509Certificate korisnickiCert = KriptoUtil.generisiPotpisanSertifikat(
                    korisnikKljucevi, korisnickoIme, caPrivatni, caSertifikat
            );

            // Pakujemo sve u korisnikov lični, zaključani .p12 sef
            KriptoUtil.sacuvajUPKCS12(
                    korisnikKljucevi, korisnickiCert, caSertifikat, lozinka, putanjaDoSertifikata
            );

        } catch (Exception e) {
            System.out.println("Greška pri kreiranju sertifikata: " + e.getMessage());
            return null;
        }

        // Kreiranje objekta i upis u CSV
        ObicniKorisnik noviGlasac = new ObicniKorisnik(korisnickoIme, lozinka, putanjaDoSertifikata, ime, prezime);
        upisiUCsv("GLASAC," + korisnickoIme + "," + lozinka + "," + ime + "," + prezime + "," + putanjaDoSertifikata);

        System.out.println("Uspješno ste se registrovali kao glasač!");
        return noviGlasac;
    }

    private static Korisnik registrujOrganizatora(Scanner unos) {
        String idBroj;
        do{
            System.out.print("Unesite id organizacije: ");
            idBroj = unos.nextLine();
        } while(daLiPostojiKorisnik(idBroj));

        System.out.print("Unesite naziv organizacije: ");
        String naziv = unos.nextLine();
        System.out.print("Unesite lozinku: ");
        String lozinka = unos.nextLine();

        // Ovdje generišemo ključeve i sertifikat
        String putanjaDoSertifikata = "data/certs/" + idBroj + ".p12";

        try {
            // Učitamo ORGANIZACIONI CA (OrgCA)
            Object[] caPodaci = KriptoUtil.ucitajCAizFajla("data/certs/OrgCA.p12", "orgcalozinka");
            PrivateKey caPrivatni = (PrivateKey) caPodaci[0];
            X509Certificate caSertifikat = (X509Certificate) caPodaci[1];

            KeyPair korisnikKljucevi = KriptoUtil.generisiKljuceve();

            // Ovdje proslijeđujemo idBroj kao identifikator
            X509Certificate korisnickiCert = KriptoUtil.generisiPotpisanSertifikat(
                    korisnikKljucevi, idBroj, caPrivatni, caSertifikat
            );

            KriptoUtil.sacuvajUPKCS12(
                    korisnikKljucevi, korisnickiCert, caSertifikat, lozinka, putanjaDoSertifikata
            );
            String putanjaDoCrt = "data/certs/" + idBroj + ".crt";
            KriptoUtil.sacuvajSertifikatKaoCRT(korisnickiCert, putanjaDoCrt);

        } catch (Exception e) {
            System.out.println("Greška pri kreiranju sertifikata: " + e.getMessage());
            return null;
        }

        Organizator noviOrganizator = new Organizator(idBroj, lozinka, putanjaDoSertifikata, naziv);
        upisiUCsv("ORGANIZATOR," + idBroj + "," + lozinka + "," + naziv + "," + putanjaDoSertifikata);

        System.out.println("Uspješno ste se registrovali kao organizator!");
        return noviOrganizator;
    }
    public static Korisnik prijaviKorisnika(Scanner unos) {
        System.out.println("\n--- PRIJAVA NA SISTEM ---");

        // UNOS SERTIFIKATA (FAJLA)
        System.out.print("1. Unesite putanju do vašeg sertifikata (npr. data/certs/korisnik.p12): ");
        String unesenaPutanja = unos.nextLine();
        File certFajl = new File(unesenaPutanja);

        if (!certFajl.exists()) {
            System.out.println("Greška: Sertifikat nije pronađen na navedenoj putanji.");
            return null;
        }

        // UNOS KORISNIČKOG IMENA (IDENTITETA)
        System.out.print("2. Unesite korisničko ime (ili ID za organizatore): ");
        String korisnickoIme = unos.nextLine();

        // Pronalazimo korisnika u bazi da uporedimo podatke
        String[] podaci = pronadjiKorisnikaUCSv(korisnickoIme);
        if (podaci == null) {
            System.out.println("Greška: Korisnik sa tim imenom ne postoji u bazi.");
            return null;
        }

        String tipKorisnika = podaci[0];
        String sacuvanaPutanja = podaci[podaci.length - 1]; // Putanja iz CSV-a

        // Sigurnosna provjera- Da li uneseni fajl uopšte pripada tom korisniku
        if (!unesenaPutanja.equals(sacuvanaPutanja)) {
            System.out.println("Greška: Priloženi sertifikat ne pripada navedenom korisniku!");
            return null;
        }

        // Provjera da li je sertifikat već na crnoj listi (CRL)
        if (KriptoUtil.jeLiPovucen(unesenaPutanja, tipKorisnika)) {
            System.out.println("PRISTUP ODBIJEN: Vaš sertifikat je POVUČEN (CRL)!");
            return null;
        }

        // 3. UNOS LOZINKE
        int brPokusaja = 0;
        while (brPokusaja < 3) {
            System.out.print("3. Unesite lozinku za otključavanje sertifikata (Preostalo pokušaja: " + (3 - brPokusaja) + "): ");
            String lozinka = unos.nextLine();

            try {
                // Pokušaj otključavanja .p12 sefa
                if (KriptoUtil.provjeriLozinkuZaP12(unesenaPutanja, lozinka)) {

                    // Ako lozinka radi, radimo punu validaciju
                    if (KriptoUtil.validirajSertifikat(unesenaPutanja, lozinka, tipKorisnika, korisnickoIme)) {
                        System.out.println("\n>>> Prijava uspješna! Digitalni identitet je validiran.");

                        // Vraćanje objekta korisnika
                        if (tipKorisnika.equals("GLASAC")) {
                            return new ObicniKorisnik(podaci[1], podaci[2], podaci[5], podaci[3], podaci[4]);
                        } else {
                            return new Organizator(podaci[1], podaci[2], podaci[4], podaci[3]);
                        }
                    }
                } else {
                    brPokusaja++;
                    System.out.println("Neispravna lozinka.");
                }
            } catch (Exception e) {
                brPokusaja++;
                System.out.println("Greška pri validaciji.");
            }
        }

        // Ako dođe do ovdje, znači da je korisnik 3 puta pogriješio lozinku
        System.out.println("\n!!! KRITIČNO: 3 neuspješna pokušaja. Sertifikat se automatski POVLAČI !!!");
        KriptoUtil.dodajUCRL(unesenaPutanja, tipKorisnika);
        return null;
    }
    private static String[] pronadjiKorisnikaUCSv(String korisnickoIme) {
        try (BufferedReader br = new BufferedReader(new FileReader("data/korisnici.csv"))) {
            String linija;
            while ((linija = br.readLine()) != null) {
                String[] podaci = linija.split(",");
                if (podaci[1].equals(korisnickoIme)) {
                    return podaci;
                }
            }
        } catch (IOException e) {
            System.out.println("Greška pri čitanju baze korisnika.");
        }
        return null;
    }


    private static boolean daLiPostojiKorisnik(String korisnickoIme) {
        File fajl = new File(CSV_FAJL);
        if (!fajl.exists()) return false;
        try (BufferedReader br = new BufferedReader(new FileReader(fajl))) {
            String linija;
            while ((linija = br.readLine()) != null) {
                String[] podaci = linija.split(",");
                if (podaci.length > 1 && podaci[1].equals(korisnickoIme)) {
                    return true;
                }
            }
        } catch (IOException e) {
            System.out.println("Greška pri čitanju baze: " + e.getMessage());
        }
        return false;
    }

    private static void upisiUCsv(String linija) {
        try (BufferedWriter bw = new BufferedWriter(new FileWriter(CSV_FAJL, true))) {
            bw.write(linija);
            bw.newLine();
        } catch (IOException e) {
            System.out.println("Greška pri upisu u bazu: " + e.getMessage());
        }
    }
}