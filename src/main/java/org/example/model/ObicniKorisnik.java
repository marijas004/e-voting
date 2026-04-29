package org.example.model;

public class ObicniKorisnik extends Korisnik{
    private String ime;
    private String prezime;
    public ObicniKorisnik(String korisnickoIme,String lozinka, String putanjaDoSertifikata, String ime, String prezime){
        super(korisnickoIme,lozinka,putanjaDoSertifikata);
        this.ime=ime;
        this.prezime=prezime;
    }
}
