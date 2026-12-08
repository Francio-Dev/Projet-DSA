

import java.math.BigInteger;
import static java.math.BigInteger.*;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.NoSuchAlgorithmException;

public class Config {

/* 
    BigInteger l = valueOf(2).pow(160).add(valueOf(7));

    BigInteger p = ONE.add((valueOf(2).pow(160).add(valueOf(7))).multiply( valueOf(2).pow(864).add(valueOf(218))));

    BigInteger g = valueOf(2).pow(( (p.subtract(ONE)).divide(l) ).intValueExact() );
*/


    public static BigInteger[] genKey(BigInteger l,BigInteger p , BigInteger g) {
        
        SecureRandom random = new SecureRandom();
        BigInteger priv = new BigInteger(l.bitLength(), random).mod(l);

        while ((priv.equals(ZERO)) ||  (priv.equals(ONE) )) {
            random = new SecureRandom();
            priv = new BigInteger(l.bitLength(), random).mod(l);
        }

        BigInteger pub = g.modPow(priv, p);

        return new BigInteger[] {priv,pub};  
    }
    
    public static BigInteger[] sign(BigInteger l,BigInteger p,BigInteger g, BigInteger priv,String txt) throws NoSuchAlgorithmException {
        SecureRandom rdm = new SecureRandom();
        BigInteger k  = new BigInteger((p.subtract(ONE)).bitLength(),rdm).mod(p.subtract(BigInteger.ONE));

        while ((k.equals(ZERO)) ||  (k.equals(ONE))) {
            rdm = new SecureRandom();
            k = new BigInteger((p.subtract(ONE)).bitLength(),rdm).mod(p.subtract(BigInteger.ONE));
        }

        // Charger le moteur de hachage SHA-256
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] octetsDuHash = md.digest(txt.getBytes());            // hacher le texte (il faut d'abord le convertir en octets)
        BigInteger hash = new BigInteger(1, octetsDuHash);          // converti en BigIntegrer


        BigInteger r =  ( g.modPow(k,p) ).mod(l) ;
        BigInteger k1= k.modInverse(l);
        BigInteger s = (k1.multiply(hash.add(priv.multiply(r)))).mod(l);

        while ( (s.equals(ZERO)) || (s.equals(ONE)) ) {
            return sign(l,p,g,priv,txt);
        }

        return new BigInteger[] {r,s};

    }

    public static boolean verif(BigInteger l,BigInteger p,BigInteger g, BigInteger pub,String txt, BigInteger r, BigInteger s  ) throws NoSuchAlgorithmException {

        // Meme procedure que dans la fonction "sign" pour l'utilisation de SHA-256.  
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] octetsDuHash = md.digest(txt.getBytes());
        BigInteger hash = new BigInteger(1, octetsDuHash); 

        BigInteger s1= s.modInverse(l);
        BigInteger rv = ( (g.modPow( (s1.multiply(hash).mod(l)), p) ).multiply( pub.modPow( ((r.multiply(s1)).mod(l)), p) ).mod(p) ).mod(l);

        //System.out.println(" 'r' calculé avec la clé publique = " + rv);

        if (r.equals(rv)) { 
            return true;
        }
        else { return false; }

    }


}







