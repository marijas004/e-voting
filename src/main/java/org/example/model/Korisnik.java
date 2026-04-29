package org.example.model;

public class Korisnik {
    private String lozinka;
    private String korisnickoIme;
    private String putanjaDoSertifikata;

    public Korisnik(String korisnickoIme,String lozinka, String putanjaDoSertifikata){
        this.lozinka=lozinka;
        this.korisnickoIme=korisnickoIme;
        this.putanjaDoSertifikata=putanjaDoSertifikata;
    }

    public String getPutanjaDoSertifikata() {
        return (String) putanjaDoSertifikata;
    }
    public String getKorisnickoIme(){
        return  this.korisnickoIme;
    }
}
