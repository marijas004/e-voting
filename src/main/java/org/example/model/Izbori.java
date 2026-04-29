package org.example.model;

import java.io.Serializable;
import java.time.LocalDateTime;
import java.util.List;

public class Izbori implements Serializable {
    private static final long serialVersionUID = 1L;

    private String id;
    private String naslov;
    private String opis;
    private LocalDateTime pocetak;
    private LocalDateTime kraj;
    private List<String> kandidati;
    private String status;
    private String hmacPecat;
    private String idOrganizatora;

    public Izbori(String id, String naslov, String opis, LocalDateTime pocetak, LocalDateTime kraj, List<String> kandidati, String idOrganizatora) {
        this.id = id;
        this.naslov = naslov;
        this.opis = opis;
        this.pocetak = pocetak;
        this.kraj = kraj;
        this.kandidati = kandidati;
        this.idOrganizatora = idOrganizatora;
        this.status = "KREIRANO";
    }

    public String getId() { return id; }
    public String getOpis() { return opis; }
    public String getNaslov() { return naslov; }
    public LocalDateTime getPocetak() { return pocetak; }
    public LocalDateTime getKraj() { return kraj; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public void setHmacPecat(String hmacPecat) { this.hmacPecat = hmacPecat; }
    public List<String> getKandidati() { return kandidati; }
    public String getHmacPecat() { return hmacPecat; }

    public String getIdOrganizatora() {
        return idOrganizatora;
    }

    public String podaciZaHmac() {
        return id + "|" + naslov + "|" + opis + "|" + pocetak + "|" + kraj + "|" + String.join(",", kandidati) + "|" + idOrganizatora;
    }

    public String getTrenutniStatus() {
        LocalDateTime sada = LocalDateTime.now();

        if (sada.isBefore(this.pocetak)) {
            return "NA ČEKANJU";
        } else if (sada.isAfter(this.pocetak) && sada.isBefore(this.kraj)) {
            return "AKTIVAN";
        } else {
            return "ZAVRŠEN";
        }
    }

    @Override
    public String toString() {
        return "[" + status + "] " + id + " - " + naslov + " (Kandidata: " + kandidati.size() + ")";
    }
}
