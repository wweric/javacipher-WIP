package app.test.cipher.pre;

import java.util.Arrays;

import io.github.wweric.javacipher.pre.Diffie;

public class DiffieTest{

    public String formatDuration(long millis){
		
		long ms 	= (millis % 1000) / 10;
        long secs 	= (millis / 1000) % 60;
        long mins 	= (millis / (1000 * 60)) % 60;
        long hrs 	= (millis / (1000 * 60 * 60));
		
		return String.format("%02dh:%02dm:%02ds:%02dms", hrs, mins, secs, ms);
	}
    
    public void printParams(int p_bits, int g_bits, int s_bits, boolean strict, Diffie local, Diffie remote){
		
		System.out.println("");
		System.out.println("-----------------------------------------------------------------------------------");
		System.out.println("                          --- Diffie Hellman Test ---                              ");
		System.out.println("-----------------------------------------------------------------------------------\n");
		
		System.out.println("");
		System.out.printf("%-19s %-8s %-8s %-10s %-10s%n", "Algorithm",     "Prime",   "Gen",    "Secret",   "Strict");
		System.out.printf("%-18s %-8s %-8s %-10s %-10s%n", "----------",   "-------", "------", "--------", "--------");
		
		System.out.printf("%-19s %-8d %-8d %-10d %-10s%n", "Diffie Hellman", p_bits,   g_bits,    s_bits,     strict);
		
		local.printParams("Local");
		remote.printParams("Remote");
		
		System.out.println("-----------------------------------------------------------------------------------\n");
	}
    
    public void test(int p_bits, int g_bits, int s_bits, boolean strict){
		
		byte[] prime;
		byte[] gen;
		
		//Bert
		Diffie bert;
		byte[] bertPublic;
		byte[] bertShared;
		
		//Ernie
		Diffie ernie;
		byte[] erniePublic;
		byte[] ernieShared;
		
		System.out.println("Starting Diffie Test...");

		//start timer
		long start = System.currentTimeMillis();
		
		// *********************************************** //
		
						//initialize Bert
		
		//init
		bert = new Diffie(p_bits, g_bits, s_bits, strict);
		
		//returns [0] = prime [1] = generator
		byte[][] params = bert.init(); 
		
		prime = params[0];
		gen   = params[1];
		
		//derive Bert's public key
		bertPublic = bert.calcPublic();

		
		
		// *********************************************** //
		
			//now we send prime, gen, and Bert's
			//public key to Ernie
		
		// *********************************************** //
		
		
						//initialize Ernie
		
		//init
		ernie = new Diffie(p_bits, g_bits, s_bits, strict);
		
		//derive Ernie's public key
		erniePublic = ernie.init(prime, gen);
		
		//Ernie calculates the shared key
		ernieShared = ernie.calcShared(bertPublic);
		
		
		
		// *********************************************** //
		
			//now we send Ernie's public key to Bert
			//to calculate the shared key as well
		
		// *********************************************** //
		
		
		//Bert calculates the shared key
		bertShared = bert.calcShared(erniePublic);

		
		// *********************************************** //
		
		
		//stop timer
		long stop = System.currentTimeMillis();

		long lap = (stop - start);
		
		
		// *********************************************** //
		
			//print params and stats
		
		// *********************************************** //
		
		
		this.printParams(p_bits, g_bits, s_bits, strict, bert, ernie);	
		
		boolean match = (Arrays.compare(bertShared, ernieShared) == 0);
		
		System.out.println("Matched Keys: "+(boolean)match);

		System.out.println("\nTime Elapsed: " +this.formatDuration(lap));
		
		System.out.println("");
		System.out.println("-----------------------------------------------------------------------------------");
		System.out.println("                      --- Diffie Hellman Test Complete ---                         ");
		System.out.println("-----------------------------------------------------------------------------------\n");
		
		
		// *********************************************** //
		
			//sanitize
		
		// *********************************************** //
		
		
		bert.clearAll();
		ernie.clearAll();
	}
    
    public DiffieTest(){
		
		int p_bits = 2048; //prime
		int g_bits = 8;	  //generator
		int s_bits = 512; //secret
		
		boolean strict = true;
		
		this.test(p_bits, g_bits, s_bits, strict);
	}
    
}
   
