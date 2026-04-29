package org.example.model;

public class Organizator extends Korisnik{
    private String nazivOrganizacije;
    private String idBrojl;
    public Organizator(String idBrojl,String lozinka,String putanjaDoSertifikata, String nazivOrganizacije){
        super(idBrojl,lozinka,putanjaDoSertifikata);
        this.nazivOrganizacije=nazivOrganizacije;
    }
}
