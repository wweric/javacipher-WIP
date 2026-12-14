#!/bin/bash

src="./src/main/java/io/github/wweric/javacipher"

test="./test"

javac -Xdiags:verbose -Xlint:deprecation -d bin		\
													\
"${src}"/core/cipher/pre/Hash.java					\
"${src}"/core/cipher/pre/Rsa.java					\
"${src}"/core/cipher/pre/Diffie.java   			    \
"${src}"/core/cipher/pre/Aes.java					\
													\
"${src}"/core/random/Primes.java					\
													\
"${src}"/pre/Hash.java								\
"${src}"/pre/Rsa.java								\
"${src}"/pre/Diffie.java   						    \
"${src}"/pre/Aes.java								\
													\
"${test}"/cipher/pre/DiffieTest.java			    \
"${test}"/Main.java                        				
														
														
# to run test:

# cd to app/bin directory
# java -cp . app.test.Main
