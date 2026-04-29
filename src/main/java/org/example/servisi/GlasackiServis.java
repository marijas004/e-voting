package org.example.servisi;
import org.example.model.GlasackiListic;
import org.example.model.Izbori;
import org.example.model.ObicniKorisnik;

import javax.crypto.SecretKey;
import java.io.*;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Scanner;
import java.util.HashMap;

public class GlasackiServis {

    public static void izvrsiGlasanje(ObicniKorisnik glasac, Izbori izbor, Scanner unos) {
        System.out.println("\n--- GLASANJE: " + izbor.getNaslov() + " ---");
        System.out.println(izbor.getOpis());

        // 1. Prikaz kandidata
        List<String> kandidati = izbor.getKandidati();
        for (int i = 0; i < kandidati.size(); i++) {
            System.out.println((i + 1) + ". " + kandidati.get(i));
        }

        // 2. Unos izbora
        int odabranaOpcija = -1;
        while (odabranaOpcija < 1 || odabranaOpcija > kandidati.size()) {
            System.out.print("Unesite broj opcije za koju glasate: ");
            try {
                odabranaOpcija = Integer.parseInt(unos.nextLine());
            } catch (NumberFormatException e) {
                System.out.println("Molimo unesite ispravan broj.");
            }
        }

        String odabraniKandidat = kandidati.get(odabranaOpcija - 1);
        System.out.println("Odabrali ste: " + odabraniKandidat);

        // 3. Sigurnosna validacija (Digitalni potpis)
        System.out.print("\nUnesite lozinku vašeg sertifikata za digitalni potpis: ");
        String lozinkaP12 = unos.nextLine();

        try {
            // Učitavanje PRIVATNOG ključa glasača za potpis (Ovo zahtijeva lozinku koju je glasač unio)
            Object[] kljuceviGlasaca = KriptoUtil.ucitajKorisnikaIzP12(glasac.getPutanjaDoSertifikata().toString(), lozinkaP12);
            PrivateKey privatniKljucGlasaca = (PrivateKey) kljuceviGlasaca[0];

            // Učitavanje JAVNOG ključa Organizatora ---
            // Učitavamo .crt fajl KONKRETNOG organizatora
            String putanjaCrtOrganizatora = "data/certs/" + izbor.getIdOrganizatora() + ".crt";
            PublicKey javniKljucOrg = KriptoUtil.ucitajJavniKljucIzSertifikata(putanjaCrtOrganizatora);

            // --- KRIPTOGRAFSKI PROCES (Hibridna enkripcija) ---

            // A) Generisanje AES ključa i enkripcija samog glasa
            SecretKey aesKljuc = KriptoUtil.generisiAESKljuc();
            byte[] enkriptovanGlas = KriptoUtil.enkriptujSimetricno(odabraniKandidat, aesKljuc);

            // B) Enkripcija AES ključa pomoću RSA (Javni ključ Organizatora)
            byte[] enkriptovanAESKljuc = KriptoUtil.enkriptujKljucAsimetricno(aesKljuc, javniKljucOrg);

            // C) Priprema podataka za potpisivanje (Spajamo enkriptovan glas i ključ u jedan niz za potpis)
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            baos.write(enkriptovanGlas);
            baos.write(enkriptovanAESKljuc);
            byte[] podaciZaPotpis = baos.toByteArray();

            // D) Digitalno potpisivanje privatnim ključem glasača
            byte[] potpis = KriptoUtil.digitalniPotpis(podaciZaPotpis, privatniKljucGlasaca);

            // E) Kreiranje potvrde (Hash-a)
            String potvrdaHash = KriptoUtil.generisiHashPotvrde(podaciZaPotpis);

            // 4. Kreiranje i snimanje glasačkog listića
            GlasackiListic listic = new GlasackiListic(
                    izbor.getId(),
                    enkriptovanGlas,
                    enkriptovanAESKljuc,
                    potpis,
                    potvrdaHash
            );

            sacuvajGlas(listic, izbor.getId());

            // 5. Ispis potvrde
            System.out.println("\n>>> GLAS JE USPJEŠNO ZABILJEŽEN I KRIPTOVAN! <<<");
            System.out.println("Vaš kontrolni kod (Hash potvrda) za provjeru glasa je:");
            System.out.println(potvrdaHash);
            System.out.println("Sačuvajte ovaj kod ukoliko želite kasnije da verifikujete svoj glas.");

        } catch (Exception e) {
            System.out.println("❌ Greška pri kriptovanju i potpisivanju glasa. Mogući razlozi: Pogrešna lozinka glasača ili nedostaje sertifikat organizatora.");
            e.printStackTrace();
        }
    }

    // Pomoćna metoda za serijalizaciju
    private static void sacuvajGlas(GlasackiListic listic, String idIzbora) {
        String putanja = "data/glasovi/" + idIzbora + ".dat";
        List<GlasackiListic> sviGlasovi = ucitajGlasove(idIzbora);
        sviGlasovi.add(listic);

        try (ObjectOutputStream oos = new ObjectOutputStream(new FileOutputStream(putanja))) {
            oos.writeObject(sviGlasovi);
        } catch (IOException e) {
            System.out.println("Greška pri snimanju glasa: " + e.getMessage());
        }
    }

    // Pomoćna metoda za učitavanje svih glasova za određene izbore
    public static List<GlasackiListic> ucitajGlasove(String idIzbora) {
        String putanja = "data/glasovi/" + idIzbora + ".dat";
        File fajl = new File(putanja);
        if (!fajl.exists()) {
            return new ArrayList<>();
        }

        try (ObjectInputStream ois = new ObjectInputStream(new FileInputStream(putanja))) {
            return (List<GlasackiListic>) ois.readObject();
        } catch (Exception e) {
            System.out.println("Greška pri učitavanju glasova.");
            return new ArrayList<>();
        }
    }
    public static void verifikujGlas(Izbori izbor, Scanner unos) {
        System.out.println("\n--- VERIFIKACIJA GLASA ---");
        System.out.print("Unesite Vaš kontrolni kod (Hash) koji ste dobili pri glasanju:\n> ");
        String uneseniHash = unos.nextLine().trim();

        // Učitavamo glasačku kutiju za odabrane izbore
        List<GlasackiListic> sviGlasovi = ucitajGlasove(izbor.getId());
        boolean pronadjen = false;

        for (GlasackiListic listic : sviGlasovi) {
            if (listic.getHashPotvrda().equals(uneseniHash)) {
                pronadjen = true;
                break;
            }
        }

        System.out.println("--------------------------------------------------");
        if (pronadjen) {
            System.out.println("✅ USPJEH: Vaš glas se bezbjedno nalazi u glasačkoj kutiji!");
        } else {
            System.err.println("❌ UPOZORENJE: Glas sa unesenim kodom nije pronađen u sistemu.");
        }
        System.out.println("--------------------------------------------------");
    }
    public static void prebrojGlasove(Izbori odabraniIzbor, Scanner unos) {
        System.out.println("\n--- POKREĆEM DEKRIPCIJU I BROJANJE GLASOVA ---");
        System.out.println("Glasanje: " + odabraniIzbor.getNaslov());

        // 1. Sigurnosna provjera: Tražimo lozinku Organizatora
        System.out.print("Unesite lozinku vašeg sertifikata (za Organizatora ID)  ");
        String lozinkaOrg = unos.nextLine();

        try {
            String putanjaP12Organizatora = "data/certs/" + odabraniIzbor.getIdOrganizatora() + ".p12";
            // 2. Učitavamo Privatni ključ organizatora
            Object[] kljuceviOrg = KriptoUtil.ucitajKorisnikaIzP12(putanjaP12Organizatora, lozinkaOrg);
            PrivateKey privatniKljucOrg = (PrivateKey) kljuceviOrg[0];

            // 3. Učitavamo listiće iz .dat fajla
            List<GlasackiListic> sviGlasovi = ucitajGlasove(odabraniIzbor.getId());

            if (sviGlasovi.isEmpty()) {
                System.out.println("Nema zabilježenih glasova za ovo glasanje.");
                return;
            }

            // Mapa za čuvanje rezultata (Kandidat -> Broj glasova)
            Map<String, Integer> rezultati = new HashMap<>();

            // Inicijalizujemo mapu sa svim kandidatima
            for (String kandidat : odabraniIzbor.getKandidati()) {
                rezultati.put(kandidat, 0);
            }

            System.out.println("Otvaram digitalnu glasačku kutiju i dekriptujem listiće...");

            // 4. Glavni proces dekripcije
            for (GlasackiListic listic : sviGlasovi) {
                // A) Otključavamo AES ključ pomoću RSA privatnog ključa
                SecretKey aesKljuc = KriptoUtil.dekriptujKljucAsimetricno(listic.getEnkriptovanAESKljuc(), privatniKljucOrg);

                // B) Dekriptujemo glas pomoću tog AES ključa
                String glasKandidat = KriptoUtil.dekriptujSimetricno(listic.getEnkriptovanGlas(), aesKljuc);

                // C) Bilježimo glas
                if (rezultati.containsKey(glasKandidat)) {
                    rezultati.put(glasKandidat, rezultati.get(glasKandidat) + 1);
                } else {
                    rezultati.put(glasKandidat, 1); // U slučaju da je upisan neko van liste (opciono)
                }
            }

            // 5. Zapisivanje u .txt fajl
            String putanjaIzvjestaja = "data/rezultati_" + odabraniIzbor.getId() + ".txt";
            try (PrintWriter upisivac = new PrintWriter(new FileWriter(putanjaIzvjestaja))) {
                upisivac.println("=========================================");
                upisivac.println("ZVANICNI REZULTATI GLASANJA");
                upisivac.println("ID Izbora: " + odabraniIzbor.getId());
                upisivac.println("Naslov: " + odabraniIzbor.getNaslov());
                upisivac.println("Ukupno obradjenih listica: " + sviGlasovi.size());
                upisivac.println("=========================================");
                upisivac.println("Raspodjela glasova:");

                for (Map.Entry<String, Integer> unosMape : rezultati.entrySet()) {
                    upisivac.println("- " + unosMape.getKey() + ": " + unosMape.getValue() + " glasova");
                }
                upisivac.println("=========================================");
            }

            System.out.println("✅ BROJANJE ZAVRŠENO!");
            System.out.println("Zvanični rezultati su preuzeti i sačuvani u fajl: " + putanjaIzvjestaja);

        } catch (Exception e) {
            System.out.println("❌ Greška pri dekripciji! Neispravna lozinka ili oštećeni podaci.");
            e.printStackTrace();
        }
    }
}