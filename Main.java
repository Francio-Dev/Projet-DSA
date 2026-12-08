import java.math.BigInteger;
import static java.math.BigInteger.*;
import java.security.MessageDigest;


public class Main {

//======================================================================================= e 
    public static String txt = " Le mot de passe du reseau wifi est : 123456 ";        //
//=======================================================================================

    public static BigInteger l = valueOf(2).pow(160).add(valueOf(7));

    public static BigInteger p = ONE.add(l.multiply( valueOf(2).pow(864).add(valueOf(218))));

    public static BigInteger g = valueOf(2).modPow( ( (p.subtract(ONE)).divide(l) ),p );


    public static void main(String[] args) throws Exception {

        System.out.println();
        
        System.out.println();
        System.out.println("Texte d'origine : " + txt);
        System.out.println();
        System.out.println(" [ TEST POUR LE TEXTE CI-DESSUS ,GENERATION DES CLÉS, UNE SIGNATURE ET UNE VERIFICATION. ] "); 

        System.out.println();
        System.out.println("--------------------------------------------------------------");
        System.out.println();

        System.out.println("GENERATION DES CLÉS");
        System.out.println();
        BigInteger[] clé = Config.genKey(l, p,g);

        System.out.println("Clé privée : " + clé[0]);
        System.out.println();
        System.out.println("Clé publique : " + clé[1]);
        System.out.println();


        System.out.println();
        System.out.println("------------------------------------------------------------" );
        System.out.println();

        System.out.println(" SIGNATURE ");
        System.out.println();

        BigInteger[] rs = Config.sign(l,p,g, clé[0], txt);
        System.out.println(" voici r  =  "  + rs[0] );
        System.out.println(" voici s  =  "  + rs[1] );

        System.out.println();
        System.out.println("------------------------------------------------------------" );
        System.out.println();
        System.out.println(" VERIFICATION ");
        System.out.println("(Affiche 'true' si le calcul de 'r' correspond bien a la signature obtenue ) ");
        System.out.println();

        boolean v = Config.verif( l, p, g, clé[1] , txt, rs[0], rs[1] );

        System.out.println( "resultat de la verification : " + v );
        System.out.println();

        System.out.println();
        System.out.println("------------------------------------------------------------" );
        System.out.println();

        //--------------------------------------------------------------------------------
        // LE PROGRAMMME QUI CALCUL LE TEMPS D'EXECUTION POUR 10000 SOGNATURE.           | 
        //--------------------------------------------------------------------------------

        System.out.println(" TEMPS D'EXECUTION POUR 10000 SIGNATURE : ");
        
        long debut = System.currentTimeMillis();

        for (int i = 0; i < 10000; i++) {
            Config.sign(l,p,g,clé[0],txt);
        }
        
        long fin = System.currentTimeMillis();

        long duree = fin - debut;

        System.out.println("Temps d'exécution : " + duree + " ms");

        System.out.println();
        System.out.println("------------------------------------------------------------" );
        System.out.println();

        //------------------------------------------------------------------------------
        // LE PROGRAMMME QUI CALCUL LE TEMPS D'EXECUTION POUR 10000 SiGNATURE.         |
        //------------------------------------------------------------------------------

        System.out.println(" TEMPS D'EXECUTION POUR 10000 Verification : ");

        long deb_1 = System.currentTimeMillis();

        for (int i = 0; i < 10000; i++) {
            Config.verif(l,p,g,clé[1],txt,rs[0],rs[1]);
        }
        
        long fin_1 = System.currentTimeMillis();

        long duree_1 = fin_1 - deb_1;

        System.out.println("Temps d'exécution : " + duree_1 + " ms");
        System.out.println();

    }
}