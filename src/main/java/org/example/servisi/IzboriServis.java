package org.example.servisi;

import org.example.model.Izbori;

import java.io.*;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Scanner;

public class IzboriServis {

    private static List<Izbori> listaIzbora = new ArrayList<>();
    private static final String CSV_PUTANJA = "data/izbori.csv";

    public static void kreirajGlasanje(Scanner unos, String ulogovaniOrganizatorId) {
        System.out.println("\n--- KREIRANJE NOVOG GLASANJA ---");

        System.out.print("Naslov: ");
        String naslov = unos.nextLine();
        System.out.print("Opis: ");
        String opis = unos.nextLine();

        DateTimeFormatter formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");
        System.out.print("Početak (yyyy-MM-dd HH:mm): ");
        LocalDateTime pocetak = LocalDateTime.parse(unos.nextLine(), formatter);
        System.out.print("Kraj (yyyy-MM-dd HH:mm): ");
        LocalDateTime kraj = LocalDateTime.parse(unos.nextLine(), formatter);

        System.out.print("Broj kandidata (2-5): ");
        int br = Integer.parseInt(unos.nextLine());
        List<String> kandidati = new ArrayList<>();
        for (int i = 0; i < br; i++) {
            System.out.print("Kandidat " + (i + 1) + ": ");
            kandidati.add(unos.nextLine());
        }

        // 1. Kreiramo objekat
        String id = "IZB_" + System.currentTimeMillis();
        Izbori noviIzbori = new Izbori(id, naslov, opis, pocetak, kraj, kandidati, ulogovaniOrganizatorId);

        // 2. GENERIŠEMO HMAC PEČAT
        String podaciZaZastitu = noviIzbori.podaciZaHmac();
        String pecat = KriptoUtil.generisiHMAC(podaciZaZastitu);
        noviIzbori.setHmacPecat(pecat);

        // 3. SNIMANJE U CSV
        try (PrintWriter out = new PrintWriter(new BufferedWriter(new FileWriter(CSV_PUTANJA, true)))) {
            String kandidatiString = String.join(";", noviIzbori.getKandidati());

            out.println(String.format("%s,%s,%s,%s,%s,%s,%s,%s,%s",
                    noviIzbori.getId(),
                    noviIzbori.getNaslov(),
                    noviIzbori.getOpis(),
                    noviIzbori.getPocetak(),
                    noviIzbori.getKraj(),
                    kandidatiString,
                    noviIzbori.getStatus(),
                    noviIzbori.getHmacPecat(),
                    noviIzbori.getIdOrganizatora()));

            System.out.println(">>> Glasanje uspješno kreirano i zaštićeno HMAC-om.");
        } catch (IOException e) {
            System.out.println("Greška pri čitanju/pisanju: " + e.getMessage());
        }
    }
    private static void sacuvajIzborUCSv(Izbori izbor) {
        try (PrintWriter out = new PrintWriter(new BufferedWriter(new FileWriter(CSV_PUTANJA, true)))) {
            String kandidatiString = String.join(";", izbor.getKandidati());

            out.println(String.format("%s,%s,%s,%s,%s,%s,%s,%s,%s",
                    izbor.getId(),
                    izbor.getNaslov(),
                    izbor.getOpis(),
                    izbor.getPocetak().toString(),
                    izbor.getKraj().toString(),
                    kandidatiString,
                    izbor.getStatus(),
                    izbor.getHmacPecat(),
                    izbor.getIdOrganizatora()));
        } catch (IOException e) {
            System.out.println("Greška pri upisu u izbori.csv: " + e.getMessage());
        }
    }

    public static List<Izbori> ucitajSveIzbore() {
        List<Izbori> ucitani = new ArrayList<>();
        File fajl = new File(CSV_PUTANJA);
        if (!fajl.exists()) return ucitani;

        try (BufferedReader br = new BufferedReader(new FileReader(fajl))) {
            String linija;
            while ((linija = br.readLine()) != null) {
                String[] p = linija.split(",");

                List<String> kand = Arrays.asList(p[5].split(";"));

                Izbori iz = new Izbori(p[0], p[1], p[2], LocalDateTime.parse(p[3]), LocalDateTime.parse(p[4]), kand, p[8]);
                iz.setStatus(p[6]);
                iz.setHmacPecat(p[7]);

                // PROVJERA INTEGRITETA: Ponovo računamo HMAC i poredimo
                String ponovoIzracunatHmac = KriptoUtil.generisiHMAC(iz.podaciZaHmac());
                if (ponovoIzracunatHmac.equals(iz.getHmacPecat())) {
                    ucitani.add(iz);
                } else {
                    iz.setStatus("KOMPROMITOVAN - PODACI IZMIJENJENI!");
                    ucitani.add(iz);
                }
            }
        } catch (Exception e) {
            System.out.println("Greška pri čitanju izbora: " + e.getMessage());
        }
        return ucitani;
    }
    public static void prikaziSvaGlasanja() {
        listaIzbora=IzboriServis.ucitajSveIzbore();
        System.out.println("\n--- LISTA SVIH GLASANJA ---");
        if (listaIzbora.isEmpty()) {
            System.out.println("Trenutno nema kreiranih glasanja.");
            return;
        }
        for (Izbori izb : listaIzbora) {
            System.out.println(izb.toString());
        }
    }
    public static void prikaziSvaGlasanjaZaAdmina() {
        List<Izbori> svi = ucitajSveIzbore();
        System.out.println("\n--- ADMINISTRATORSKI PREGLED IZBORA ---");
        for (Izbori iz : svi) {
            if (iz.getStatus().contains("KOMPROMITOVAN")) {
                System.err.println("!!! UPOZORENJE: " + iz.getNaslov() + " - INTEGRITET NARUŠEN!");
            } else {
                System.out.println(iz.getNaslov() + " [" + iz.getTrenutniStatus() + "]");
            }
        }
    }
    public static void prikaziAktivnaGlasanjaZaGlasaca() {
        List<Izbori> sviIzbori = ucitajSveIzbore(); // Ova metoda već provjerava HMAC
        System.out.println("\n--- DOSTUPNA GLASANJA ---");

        int brojac = 0;
        for (Izbori iz : sviIzbori) {
            // Prikazujemo samo one koji su AKTIVNI i nisu kompromitovani
            if (iz.getTrenutniStatus().equals("AKTIVAN") && !iz.getStatus().contains("KOMPROMITOVAN")) {
                brojac++;
                System.out.println(brojac + ". " + iz.getNaslov());
                System.out.println("   Opis: " + iz.getOpis());
                System.out.println("   Kandidati: " + String.join(", ", iz.getKandidati()));
                System.out.println("   Zatvara se: " + iz.getKraj());
                System.out.println("-------------------------");
            }
        }

        if (brojac == 0) {
            System.out.println("Trenutno nema aktivnih glasanja.");
        }
    }
}