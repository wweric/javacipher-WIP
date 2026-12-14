package io.github.wweric.javacipher.core.random;

import java.math.BigInteger;
import java.security.SecureRandom;

public class Primes{

	private SecureRandom random;
	
	private int     bits;
	private int     certainty;
	private boolean	safe;
	private boolean strict;
	
	private final int[] primes = {
        2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 
        73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 
        157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 
        239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317, 
        331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 
        421, 431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 
        509, 521, 523, 541, 547, 557, 563, 569, 571, 577, 587, 593, 599, 601, 607
    };
    
    // ************************* ASSERTION ************************** //

	public boolean isPrimitiveRoot(byte[] prime, byte[] generator){
		
		BigInteger p = new BigInteger(prime);
		BigInteger g = new BigInteger(generator);
		
		//original prime (q) = (p - 1) / 2
		BigInteger q = p.subtract(BigInteger.ONE).shiftRight(1);
		
		//check (g^2 mod p == 1)
		if(g.modPow(BigInteger.TWO, p).equals(BigInteger.ONE)) return false;
				
        //check (g^q mod p == 1)
		if(g.modPow(q, p).equals(BigInteger.ONE)) return false;
		
		return true; //is generator
	}
	
	public boolean isSafe(byte[] prime){
		
		BigInteger p = new BigInteger(prime);
		
		//original prime (q) = (p - 1) / 2
		BigInteger q = p.subtract(BigInteger.ONE).shiftRight(1);
		
		//check ((p - 1) / 2) is prime
		if(!(q.isProbablePrime(this.certainty))) return false;
		
		return true; //is safe
	}
	
    // ******************** FAST COMPOSITE TEST ********************* //

	public boolean sieve(BigInteger prime){
	    
		long rem = 0;
		
		for(int q : this.primes){
			
			//remainder = (p mod q)
			rem = prime.remainder(BigInteger.valueOf(q)).longValue();
			
			//definite composite
			if(rem == 0){ return false; }
			 
		    //definite composite
			if((((2 * rem) + 1 ) % q) == 0) { return false; }
		}
		
		return true; //possible prime
	}
    
    // *********************** PRIMITIVE ROOT *********************** //
    
    public BigInteger primitiveRoot(BigInteger prime, int bits){
		
		//original prime (q) = (p - 1) / 2
		BigInteger q = prime.subtract(BigInteger.ONE).shiftRight(1);
		
		//make sure ((p - 1) / 2) is prime
		if(!(q.isProbablePrime(this.certainty))){
			
			return BigInteger.ZERO;	//(p) is not a safe prime
		}
		
		//first primitive root candidate(minus one)
		BigInteger g = BigInteger.ONE;
		
		//(p - 1) for finding factors
		//BigInteger t = prime.subtract(BigInteger.ONE);
		
		//(2) and (q) are the only two factors of (p - 1)
		//and if either check fails, not safe prime
			
		if(bits < 16){ //find least primitive root
			
			while(true){
				
				g = g.add(BigInteger.ONE); 
			
				//check (g^2 mod p == 1)
				if(g.modPow(BigInteger.TWO, prime).equals(BigInteger.ONE)) continue;
				
                //check (g^q mod p == 1)
				if(g.modPow(q, prime).equals(BigInteger.ONE)) continue;
				
				break; //passed both checks
			}
		
		}else if(bits > 15){ //find primitive root of (bits) length
				
			while(true){
				
				g = new BigInteger(bits, this.random);
			
				//check (g^2 mod p == 1)
				if(g.modPow(BigInteger.TWO, prime).equals(BigInteger.ONE)) continue;
				
                //check (g^q mod p == 1)
				if(g.modPow(q, prime).equals(BigInteger.ONE)) continue;
				
				break; //passed both checks
			}
		}
		
		return g; 
	}
    
    public BigInteger primitiveRoot(BigInteger prime){
		
		return this.primitiveRoot(prime, 0);
	}
    
    // **************************** SAFE **************************** //

    public BigInteger generateSafe(int bits, int certainty, boolean strict){
		
		int q_bits = (bits - 1); 

		while(true){
			
			//random odd number 1 bit smaller
			BigInteger q = new BigInteger(q_bits, this.random).setBit(0);
			
			//quick test
			if(!(sieve(q))){ continue; /* composite */ } 
			
			//safe prime (p) = 2q + 1  >  the reason for (bits - 1)
			BigInteger p = q.shiftLeft(1).add(BigInteger.ONE);

			//try another if not exact requested bit length
			if(strict && (p.bitLength() != bits)) { continue; }
				
			//quick test
			if(!(sieve(p))){ continue; /* composite */ }

			//final test
			if(q.isProbablePrime(certainty)){
				
				if(p.isProbablePrime(certainty)) return p;
			}
		}
	}
	
	public BigInteger generateSafe(int bits, boolean strict){
		
		return this.generateSafe(bits, this.certainty, strict);
	}
	
	public BigInteger generateSafe(int bits){
		
		return this.generateSafe(bits, this.certainty, this.strict);
	}

    public BigInteger generateSafe(){
		
		return this.generateSafe(this.bits, this.certainty, this.strict);
	}
	
    // ************************** STANDARD ************************** //

    public BigInteger generate(int bits, int certainty, boolean safe, boolean strict){
		
		if(safe){ return this.generateSafe(bits, certainty, strict); }
				
		while(true){
			
			//random odd number
			BigInteger p = new BigInteger(bits, this.random).setBit(0);

			//try another if not exact requested (bits)
			if(strict && (p.bitLength() != bits)) { continue; }

			//quick test
			if(!(sieve(p))){ continue; /* composite */ } 
			
			//final test
			if(p.isProbablePrime(certainty)) return p; 
		}
	}
    
    public BigInteger generate(int bits, boolean safe, boolean strict){
		
		return this.generate(bits, this.certainty, safe, strict);
	}
    
    public BigInteger generate(int bits, boolean safe){
		
		return this.generate(bits, this.certainty, safe, this.strict);
	}
	
	public BigInteger generate(int bits){
	
		return this.generate(bits, this.certainty, this.safe, this.strict);
	}
    
    public BigInteger generate(){
	
		return this.generate(this.bits, this.certainty, this.safe, this.strict);
	}
    
	// ************************* CONSTRUCTOR ************************ //

	public Primes(int bits, int certainty, boolean safe, boolean strict){
		
		this.random = new SecureRandom();
		
		this.bits      = bits;
		this.certainty = certainty;
		this.safe      = safe;
		this.strict    = strict;
	}
	
	public Primes(int bits, boolean safe, boolean strict){
		
		this.random = new SecureRandom();
		
		this.bits      = bits;
		this.certainty = 40;
		this.safe      = safe;
		this.strict    = strict;
	}
	
	public Primes(int bits, boolean safe){
		
		this.random = new SecureRandom();
		
		this.bits      = bits;
		this.certainty = 40;
		this.safe      = safe;
		this.strict    = false;
	}
	
	public Primes(){
		
		//defaults
		
		this.random = new SecureRandom();
		
		this.bits      = 2048;
		this.certainty = 40;
		this.safe      = false;
		this.strict    = false;
	}
	
}
