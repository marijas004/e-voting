package org.example.model;

import org.example.servisi.KriptoUtil;

import java.io.Serializable;

public class GlasackiListic implements Serializable {

    // Obavezno za serijalizaciju
    private static final long serialVersionUID = 1L;

    private String idIzbora;
    private byte[] enkriptovanGlas;
    private byte[] enkriptovanAESKljuc;
    private byte[] potpis;
    private String hashPotvrda;

    public GlasackiListic(String idIzbora, byte[] enkriptovanGlas, byte[] enkriptovanAESKljuc, byte[] potpis, String hashPotvrda) {
        this.idIzbora = idIzbora;
        this.enkriptovanGlas = enkriptovanGlas;
        this.enkriptovanAESKljuc = enkriptovanAESKljuc;
        this.potpis = potpis;
        this.hashPotvrda = hashPotvrda;
    }


    public String getIdIzbora() {
        return idIzbora;
    }

    public byte[] getEnkriptovanGlas() {
        return enkriptovanGlas;
    }

    public byte[] getEnkriptovanAESKljuc() {
        return enkriptovanAESKljuc;
    }

    public byte[] getPotpis() {
        return potpis;
    }

    public String getHashPotvrda() {
        return hashPotvrda;
    }
}
