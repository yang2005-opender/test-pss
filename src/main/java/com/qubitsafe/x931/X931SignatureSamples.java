package com.qubitsafe.x931;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;

public class X931SignatureSamples {

    public byte[] signWithSha256RsaX931(byte[] payload) {
        try {
            KeyPair kp = generateRsaKeyPair();
            Signature sig = Signature.getInstance("SHA256withRSA/X9.31");
            sig.initSign(kp.getPrivate());
            sig.update(payload);
            return sig.sign();
        } catch (Throwable ignored) {
            return new byte[0];
        }
    }

    public byte[] signWithSha1RsaX931(byte[] payload) {
        try {
            KeyPair kp = generateRsaKeyPair();
            Signature sig = Signature.getInstance("SHA1withRSA/X9.31");
            sig.initSign(kp.getPrivate());
            sig.update(payload);
            return sig.sign();
        } catch (Throwable ignored) {
            return new byte[0];
        }
    }

    public byte[] signWithRipemd160RsaX931(byte[] payload) {
        try {
            KeyPair kp = generateRsaKeyPair();
            Signature sig = Signature.getInstance("RIPEMD160withRSA/X9.31");
            sig.initSign(kp.getPrivate());
            sig.update(payload);
            return sig.sign();
        } catch (Throwable ignored) {
            return new byte[0];
        }
    }

    public byte[] signWithSha256RsaPkcs1v15(byte[] payload) {
        try {
            KeyPair kp = generateRsaKeyPair();
            Signature sig = Signature.getInstance("SHA256withRSA");
            sig.initSign(kp.getPrivate());
            sig.update(payload);
            return sig.sign();
        } catch (Throwable ignored) {
            return new byte[0];
        }
    }

    private KeyPair generateRsaKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }
}
