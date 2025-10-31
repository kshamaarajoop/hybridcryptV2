import postquantume as mlkem

# ML-KEM-512
pk, sk = mlkem.keygen_512()
ct, ss = mlkem.encaps_512(pk)
ss = mlkem.decaps_512(sk, ct)
print(pk,sk)
# ML-KEM-768 (Recommended)
pk, sk = mlkem.keygen_768()
ct, ss = mlkem.encaps_768(pk)
ss = mlkem.decaps_768(sk, ct)

# ML-KEM-1024
pk, sk = mlkem.keygen_1024()
ct, ss = mlkem.encaps_1024(pk)
ss = mlkem.decaps_1024(sk, ct)

