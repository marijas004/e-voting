package org.example;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.example.model.Izbori;
import org.example.model.Korisnik;
import org.example.model.ObicniKorisnik;
import org.example.servisi.AutentifikacijaServis;
import org.example.servisi.IzboriServis;
import org.example.servisi.KriptoUtil;
import org.example.servisi.GlasackiServis;

import java.security.Security;
import java.util.ArrayList;
import java.util.List;
import java.util.Scanner;

public class Main {

    public static void main(String[] args) {
        Security.addProvider(new BouncyCastleProvider());
        KriptoUtil.inicijalizujRootCA();
        Scanner unos = new Scanner(System.in);
        int opt = 0;
        Korisnik currUser;

        do {
            System.out.println("\n=== SISTEM ZA E-GLASANJE ===");
            System.out.println("Odaberite opciju: ");
            System.out.println("1. Registrujte se");
            System.out.println("2. Prijavite se");
            System.out.println("3. Završi sa radom");
            System.out.print("Vaš izbor: ");

            opt = unos.nextInt();
            unos.nextLine();

            switch (opt) {
                case 1:
                    currUser=AutentifikacijaServis.registrujKorisnika(unos);
                    break;
                case 2:
                    currUser = AutentifikacijaServis.prijaviKorisnika(unos);

                    if (currUser != null) {
                        // --- LOGIKA ZA OBIČNOG KORISNIKA ---
                        if (currUser instanceof ObicniKorisnik) {
                            int opcijaGlasac;
                            do {
                                System.out.println("\n=== MENI GLASAČA ===");
                                System.out.println("Dobrodošli!");
                                System.out.println("1. Pregledaj aktivne izbore");
                                System.out.println("2. Glasaj");
                                System.out.println("3. Verifikuj svoj glas (pomoću Hash koda)");
                                System.out.println("4. Odjavi se");
                                System.out.print("Vaš izbor: ");

                                opcijaGlasac = unos.nextInt();
                                unos.nextLine();

                                switch (opcijaGlasac) {
                                    case 1:
                                        System.out.println("Prikazujem listu aktivnih izbora...");
                                        IzboriServis.prikaziAktivnaGlasanjaZaGlasaca();
                                        break;
                                    case 2:
                                        System.out.println("\n--- POKREĆEM PROCES GLASANJA ---");

                                        // 1. Učitavamo sve izbore i pronalazimo samo one koji su AKTIVNI
                                        List<Izbori> sviIzbori = IzboriServis.ucitajSveIzbore();
                                        List<Izbori> aktivniIzbori = new ArrayList<>();

                                        for (Izbori izb : sviIzbori) {
                                            if (izb.getTrenutniStatus().equals("AKTIVAN") && !izb.getStatus().contains("KOMPROMITOVAN")) {
                                                aktivniIzbori.add(izb);
                                            }
                                        }

                                        // 2. Ako nema aktivnih, prekidamo akciju
                                        if (aktivniIzbori.isEmpty()) {
                                            System.out.println("Trenutno nema dostupnih glasanja za koja možete glasati.");
                                            break;
                                        }

                                        // 3. Prikazujemo listu glasaču da odabere
                                        System.out.println("Dostupna glasanja:");
                                        for (int i = 0; i < aktivniIzbori.size(); i++) {
                                            System.out.println((i + 1) + ". " + aktivniIzbori.get(i).getNaslov() + " (Kraj: " + aktivniIzbori.get(i).getKraj() + ")");
                                        }

                                        // 4. Unos rednog broja glasanja
                                        System.out.print("\nUnesite redni broj glasanja (ili 0 za povratak nazad): ");
                                        int odabir = -1;
                                        try {
                                            odabir = Integer.parseInt(unos.nextLine());
                                        } catch (NumberFormatException e) {
                                            System.out.println("Neispravan unos.");
                                        }

                                        // 5. Ako je korisnik odabrao ispravan broj, pokrećemo kriptografski proces
                                        if (odabir > 0 && odabir <= aktivniIzbori.size()) {
                                            Izbori odabranoGlasanje = aktivniIzbori.get(odabir - 1);
                                            GlasackiServis.izvrsiGlasanje((ObicniKorisnik) currUser, odabranoGlasanje, unos);
                                        } else if (odabir == 0) {
                                            System.out.println("Odustali ste od glasanja.");
                                        } else {
                                            System.out.println("Nepostojeći izbor.");
                                        }
                                        break;
                                    case 3:
                                        System.out.println("\n--- POKREĆEM PROCES VERIFIKACIJE GLASA ---");

                                        // Učitavamo izbore da korisnik odabere za koje glasanje vrši provjeru
                                        List<Izbori> sviIzboriVerifikacija = IzboriServis.ucitajSveIzbore();
                                        List<Izbori> dostupniIzbori = new ArrayList<>();

                                        for (Izbori izb : sviIzboriVerifikacija) {
                                            // Prikazujemo i aktivna i završena glasanja, bitno je samo da nisu kompromitovana
                                            if (!izb.getStatus().contains("KOMPROMITOVAN")) {
                                                dostupniIzbori.add(izb);
                                            }
                                        }

                                        if (dostupniIzbori.isEmpty()) {
                                            System.out.println("Trenutno nema dostupnih glasanja za verifikaciju.");
                                            break;
                                        }

                                        System.out.println("Dostupna glasanja za verifikaciju:");
                                        for (int i = 0; i < dostupniIzbori.size(); i++) {
                                            System.out.println((i + 1) + ". " + dostupniIzbori.get(i).getNaslov() + " (Status: " + dostupniIzbori.get(i).getTrenutniStatus() + ")");
                                        }

                                        System.out.print("\nUnesite redni broj glasanja (ili 0 za povratak nazad): ");
                                        int odabirVerifikacija = -1;
                                        try {
                                            odabirVerifikacija = Integer.parseInt(unos.nextLine());
                                        } catch (NumberFormatException e) {
                                            System.out.println("Neispravan unos.");
                                        }

                                        if (odabirVerifikacija > 0 && odabirVerifikacija <= dostupniIzbori.size()) {
                                            Izbori odabranoGlasanjeVerifikacija = dostupniIzbori.get(odabirVerifikacija - 1);
                                            GlasackiServis.verifikujGlas(odabranoGlasanjeVerifikacija, unos);
                                        } else if (odabirVerifikacija == 0) {
                                            System.out.println("Odustali ste od verifikacije.");
                                        } else {
                                            System.out.println("Nepostojeći izbor.");
                                        }
                                        break;
                                    case 4:
                                        System.out.println("Odjavljujem vas sa sistema...");
                                        currUser = null;
                                        break;
                                    default:
                                        System.out.println("Nepostojeća opcija. Pokušajte ponovo.");
                                }
                            } while (opcijaGlasac != 4);
                        }
                        // --- LOGIKA ZA ORGANIZATORA ---
                        else {
                            int opcijaOrg;
                            do {
                                System.out.println("\n=== MENI ORGANIZATORA ===");
                                System.out.println("Dobrodošli u administratorski panel!");
                                System.out.println("1. Kreiraj nove izbore");
                                System.out.println("2. Pregledaj sve kreirane izbore");
                                System.out.println("3. Prebroj glasove");
                                System.out.println("4. Odjavi se");
                                System.out.print("Vaš izbor: ");

                                opcijaOrg = unos.nextInt();
                                unos.nextLine();

                                switch (opcijaOrg) {
                                    case 1:
                                        IzboriServis.kreirajGlasanje(unos, currUser.getKorisnickoIme());
                                        break;
                                    case 2:
                                        IzboriServis.prikaziSvaGlasanjaZaAdmina();
                                        break;
                                    case 4:
                                        System.out.println("Odjava sa sistema");
                                        break;
                                    case 3:
                                        System.out.println("\n--- PREBROJAVANJE GLASOVA ---");
                                        List<Izbori> sviIzboriPrebrojavanje = IzboriServis.ucitajSveIzbore();
                                        List<Izbori> zavrseniIzbori = new ArrayList<>();

                                        for (Izbori izb : sviIzboriPrebrojavanje) {
                                            // Prikazujemo samo one izbore čije je vrijeme isteklo i nisu kompromitovani
                                            if (izb.getTrenutniStatus().equals("ZAVRŠEN") && !izb.getStatus().contains("KOMPROMITOVAN")) {
                                                zavrseniIzbori.add(izb);
                                            }
                                        }

                                        if (zavrseniIzbori.isEmpty()) {
                                            System.out.println("Trenutno nema završenih izbora spremnih za brojanje.");
                                            break;
                                        }

                                        System.out.println("Završeni izbori:");
                                        for (int i = 0; i < zavrseniIzbori.size(); i++) {
                                            System.out.println((i + 1) + ". " + zavrseniIzbori.get(i).getNaslov());
                                        }

                                        System.out.print("\nUnesite redni broj izbora za prebrojavanje (ili 0 za izlaz): ");
                                        int odabirBrojanje = -1;
                                        try {
                                            odabirBrojanje = Integer.parseInt(unos.nextLine());
                                        } catch (NumberFormatException e) {
                                            System.out.println("Neispravan unos.");
                                        }

                                        if (odabirBrojanje > 0 && odabirBrojanje <= zavrseniIzbori.size()) {
                                            Izbori glasanjeZaBrojanje = zavrseniIzbori.get(odabirBrojanje - 1);
                                            GlasackiServis.prebrojGlasove(glasanjeZaBrojanje, unos);
                                        } else if (odabirBrojanje == 0) {
                                            System.out.println("Odustali ste od brojanja.");
                                        } else {
                                            System.out.println("Nepostojeći izbor.");
                                        }
                                        break;
                                    default:
                                        System.out.println("Nepostojeća opcija. Pokušajte ponovo.");
                                }
                            } while (opcijaOrg != 4);
                        }
                    }
                    break;
                case 3:
                    System.out.println("Hvala na korištenju sistema. Doviđenja!");
                    break;
                default:
                    System.out.println("Nepostojeća opcija. Molimo pokušajte ponovo.");
            }

        } while(opt != 3);

        unos.close();
    }
}