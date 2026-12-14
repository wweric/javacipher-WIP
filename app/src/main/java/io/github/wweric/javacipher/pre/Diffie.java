package io.github.wweric.javacipher.pre;
 
import java.math.BigInteger;

public class Diffie{
	
	private io.github.wweric.javacipher.core.cipher.pre.Diffie diffie;

	// ************************ TEMPORARY *************************** //

	//methods in the 'temporary' section are for development
	//testing purposes only
	
	public void printParams(String name){
		
		this.diffie.printParams(name);
	}
	
	// ************************ SANITATION ************************** //

	public void clearAll(){
		
		this.diffie.clearAll();
	}
	
	// **************************** KEYS **************************** //

	public byte[] calcShared(byte[] remote){
		
		//remote = remote public key
		
		return this.diffie.calcShared(remote);
    }
	
	public byte[] calcPublic(){
        
        return this.diffie.calcPublic();
    }
	
	// *********************** GET/SET P and G ********************** //

	public byte[] init(byte[] prime, byte[] generator){
		
		//error returns: 1 = bad prime 2 = bad generator
		
		//success returns: public key
		
		return this.diffie.init(prime, generator);
	}
    
    public byte[][] init(){
		
		//returns [0] = prime [1] = generator
		
		return this.diffie.init();
    }
	
	// ************************* CONSTRUCTOR ************************ //

	public Diffie(int p_bits, int g_bits, int s_bits, boolean strict){
		
		//p = prime, g = generator, s = secret
		
		this.diffie = new io.github.wweric.javacipher.core.cipher.pre.Diffie(p_bits, g_bits, s_bits, strict);
	}
	
	public Diffie(int p_bits, int s_bits, boolean strict){
		
		this.diffie = new io.github.wweric.javacipher.core.cipher.pre.Diffie(p_bits, s_bits, strict);
	}
	
	public Diffie(int p_bits, boolean strict){
		
		this.diffie = new io.github.wweric.javacipher.core.cipher.pre.Diffie(p_bits, strict);
	}
    
	public Diffie(){
		
		this.diffie = new io.github.wweric.javacipher.core.cipher.pre.Diffie();
	}
	
}
