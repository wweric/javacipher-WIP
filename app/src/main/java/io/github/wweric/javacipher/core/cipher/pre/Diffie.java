package io.github.wweric.javacipher.core.cipher.pre;

import java.security.SecureRandom;
import java.math.BigInteger;
import java.util.concurrent.ThreadLocalRandom;

import io.github.wweric.javacipher.core.random.Primes;

public class Diffie{

    private SecureRandom random;
    
    private byte[] safePrime;
    private byte[] generator;

	private byte[] publicKey;
	
    private byte[] secretKey;      
    private byte[] sharedKey; 
    
    private int p_bits;	//prime 
    private int g_bits; //generator
    private int s_bits; //secret
    
    private Primes primes; 
    
    private boolean strict;

	
	// ************************ TEMPORARY *************************** //

	//methods in the 'temporary' section are for development
	//testing purposes only
	
	public void printRow(int cols_l, int cols_r, String value_l, String value_r){
		
		//development testing only!

		int start = 0;
        
        while (start < value_r.length() || start == 0) {
            
            //find end of chunk
            int end = Math.min(start + cols_r, value_r.length());
            
            //get chunk
            String chunk = value_r.substring(start, end);

            //print row label if starting, else leave empty padded
            String label = (start == 0) ? value_l : "";
            
            if(start == 0){ //if first line
				
				//print line with ">"
				System.out.printf("%-"+cols_l+"s > %-" +cols_r+"s%n", label, chunk);
			
			}else{
				
				//print line without ">"
				System.out.printf("%-"+cols_l+"s   %-"+cols_r+"s%n", label, chunk);
			}
            
			start += cols_r;
        }
		
		System.out.println("");
	}
	
	public void printParams(String name){
		
		//development testing only!
		
		int width  = 80; //terminal
		int cols_l = 12; //left column
		int cols_r = 68; //right column
		
		BigInteger _prime     = new BigInteger(this.safePrime);
		BigInteger _generator = new BigInteger(this.generator);
		BigInteger _secretKey = new BigInteger(1, this.secretKey);
		BigInteger _publicKey = new BigInteger(this.publicKey);
		BigInteger _sharedKey = new BigInteger(this.sharedKey);
		
		String prime     = _prime.toString();
		String generator = _generator.toString();
		String secretKey = _secretKey.toString();
		String publicKey = _publicKey.toString();
		String sharedKey = _sharedKey.toString();
				
		System.out.println("");
		System.out.printf("%s %n", "------------------------------------");
		System.out.printf("%s %n", "        "+name+"'s Parameters       ");
		System.out.printf("%s %n", "------------------------------------");
		System.out.println("");
		
		String label;
		
		label = "Prime("+_prime.bitLength()+")";
		this.printRow(cols_l, cols_r, label, prime);

		label = "Gen("+_generator.bitLength()+")";
		this.printRow(cols_l, cols_r, label, generator);

		label = "Secret("+_secretKey.bitLength()+")";
		this.printRow(cols_l, cols_r, label, secretKey);

		label = "Public("+_publicKey.bitLength()+")";
		this.printRow(cols_l, cols_r, label, publicKey);

		label = "Shared("+_sharedKey.bitLength()+")";
		this.printRow(cols_l, cols_r, label, sharedKey);
	}
	
	// ************************ SANITATION ************************** //

	public void clear(byte[] data){
		
		if(data != null){
			
			int len = data.length;
		
			for(int i = 0; i < len; i++) data[i] = 0;
		}
	}
	
	public void clearAll(){
		
		this.clear(this.sharedKey);
		this.clear(this.secretKey);
		this.clear(this.publicKey);
		this.clear(this.generator);
		this.clear(this.safePrime);
	}
	
	// ************************ VALIDATION ************************** //

	public boolean isPrimitiveRoot(byte[] prime, byte[] generator){
		
		return this.primes.isPrimitiveRoot(prime, generator);
	}
	
	public boolean isSafe(byte[] prime){
		
		return this.primes.isSafe(prime);
	}
	
	// **************************** KEYS **************************** //

	private byte[] randomSecret(int bits){
        
        //zero out old secret
        this.clear(this.secretKey);
        
        /*
        //random odd number
		BigInteger secret = new BigInteger(bits, ThreadLocalRandom.current()).setBit(0);
        
        while(this.strict && (secret.bitLength() != bits)){
			
			//try another until exactly (bits) length
			secret = new BigInteger(bits, ThreadLocalRandom.current()).setBit(0);
		}
        
        this.secretKey = secret.toByteArray();
        */
        
        //allocate new memory
        this.secretKey = new byte[(bits / 8)];
        
		//fill (this.secretKey) with random bytes
		this.random.nextBytes(this.secretKey);
        
        //set msb of first byte to 1
		if(this.strict){ this.secretKey[0] |= 0x80; }
        
        //set lsb of last byte to 1(odd)
        //this.secretKey[(bits / 8) - 1] |= 0x01;
        
        
        return this.secretKey;
    }
	
	public byte[] calcShared(byte[] remote){
		
		//remote = remote public key
		
		this.sharedKey = new BigInteger(remote).modPow(new BigInteger(1, this.secretKey), new BigInteger(this.safePrime)).toByteArray();
		
		return this.sharedKey;
    }

	public byte[] calcPublic(){
        
        this.secretKey = this.randomSecret(this.s_bits);
        
        this.publicKey = new BigInteger(this.generator).modPow(new BigInteger(1, this.secretKey), new BigInteger(this.safePrime)).toByteArray();
        
        return this.publicKey; 
    }
	
	// ********************* GET/SET P/G/Public ********************* //

	public byte[] init(byte[] prime, byte[] generator){
		        
        //error returns: 1 = bad prime 2 = bad generator
		
		//success returns: public key
        
        //validate
        if(!this.isSafe(prime)) return new byte[]{1};
        if(!this.isPrimitiveRoot(prime, generator)) return new byte[]{2};
        
        //passed validation
        this.safePrime = prime;
        this.generator = generator;

		return this.calcPublic(); 
	}
    
    public byte[][] init(){

		boolean safe = true;
		
		this.safePrime = this.primes.generate(this.p_bits, safe, this.strict).toByteArray();
        
        this.generator = this.primes.primitiveRoot(new BigInteger(this.safePrime), this.g_bits).toByteArray();
		
		return new byte[][]{ this.safePrime, this.generator };
    }
	
	// ************************* CONSTRUCTOR ************************ //

	public Diffie(int p_bits, int g_bits, int s_bits, boolean strict){
		
		this.random = new SecureRandom();
		
		this.p_bits = p_bits;	
		this.g_bits = g_bits;	
		this.s_bits = s_bits;
		
		this.primes = new Primes();
		
		this.strict = strict;
	}
	
	public Diffie(int p_bits, int s_bits, boolean strict){
			
		this.random = new SecureRandom();

		this.p_bits = p_bits;
		this.g_bits = 8;    
        this.s_bits = s_bits; 
        
        this.primes = new Primes();
        
        this.strict = strict;
	}
	
	public Diffie(int p_bits, boolean strict){

		this.random = new SecureRandom();

		this.p_bits = p_bits;
		this.g_bits = 8;    
        this.s_bits = 512; 
        
        this.primes = new Primes();
        
        this.strict = strict;
	}
	
	public Diffie(int p_bits){

		this.random = new SecureRandom();

		this.p_bits = p_bits;
		this.g_bits = 8;    
        this.s_bits = 512; 
        
        this.primes = new Primes();
        
        this.strict = false;
	}
    
    public Diffie(){
				
		this.random = new SecureRandom();

		//defaults
        this.p_bits = 2048;	//prime
        this.g_bits = 8;    //generator
        this.s_bits = 512;  //secret
        
        this.primes = new Primes();
        
        this.strict = false;
	}
}
