#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <vector>
#include <stdexcept>
#include <memory>

// Include liboqs
extern "C" {
    #include <oqs/oqs.h>
}

#define STRINGIFY(x) #x
#define MACRO_STRINGIFY(x) STRINGIFY(x)

namespace py = pybind11;

// RAII wrapper for OQS_KEM to ensure proper cleanup
class OQS_KEM_Wrapper {
public:
    explicit OQS_KEM_Wrapper(const char* alg_name) {
        kem = OQS_KEM_new(alg_name);
        if (!kem) {
            throw std::runtime_error(std::string("Failed to create KEM: ") + alg_name);
        }
    }
    
    ~OQS_KEM_Wrapper() {
        if (kem) {
            OQS_KEM_free(kem);
        }
    }
    
    // Delete copy constructor and assignment
    OQS_KEM_Wrapper(const OQS_KEM_Wrapper&) = delete;
    OQS_KEM_Wrapper& operator=(const OQS_KEM_Wrapper&) = delete;
    
    OQS_KEM* get() { return kem; }
    
private:
    OQS_KEM* kem = nullptr;
};

// ML-KEM-512 functions
std::pair<std::vector<uint8_t>, std::vector<uint8_t>> keygen_512() {
    OQS_KEM_Wrapper kem(OQS_KEM_alg_ml_kem_512);
    
    std::vector<uint8_t> public_key(kem.get()->length_public_key);
    std::vector<uint8_t> secret_key(kem.get()->length_secret_key);
    
    OQS_STATUS status = OQS_KEM_keypair(kem.get(), public_key.data(), secret_key.data());
    if (status != OQS_SUCCESS) {
        throw std::runtime_error("ML-KEM-512 keypair generation failed");
    }
    
    return {public_key, secret_key};
}

std::pair<std::vector<uint8_t>, std::vector<uint8_t>> encaps_512(const std::vector<uint8_t>& public_key) {
    OQS_KEM_Wrapper kem(OQS_KEM_alg_ml_kem_512);
    
    if (public_key.size() != kem.get()->length_public_key) {
        throw std::invalid_argument("Invalid public key size for ML-KEM-512");
    }
    
    std::vector<uint8_t> ciphertext(kem.get()->length_ciphertext);
    std::vector<uint8_t> shared_secret(kem.get()->length_shared_secret);
    
    OQS_STATUS status = OQS_KEM_encaps(
        kem.get(),
        ciphertext.data(),
        shared_secret.data(),
        public_key.data()
    );
    
    if (status != OQS_SUCCESS) {
        throw std::runtime_error("ML-KEM-512 encapsulation failed");
    }
    
    return {ciphertext, shared_secret};
}

std::vector<uint8_t> decaps_512(const std::vector<uint8_t>& secret_key, const std::vector<uint8_t>& ciphertext) {
    OQS_KEM_Wrapper kem(OQS_KEM_alg_ml_kem_512);
    
    if (secret_key.size() != kem.get()->length_secret_key) {
        throw std::invalid_argument("Invalid secret key size for ML-KEM-512");
    }
    
    if (ciphertext.size() != kem.get()->length_ciphertext) {
        throw std::invalid_argument("Invalid ciphertext size for ML-KEM-512");
    }
    
    std::vector<uint8_t> shared_secret(kem.get()->length_shared_secret);
    
    OQS_STATUS status = OQS_KEM_decaps(
        kem.get(),
        shared_secret.data(),
        ciphertext.data(),
        secret_key.data()
    );
    
    if (status != OQS_SUCCESS) {
        throw std::runtime_error("ML-KEM-512 decapsulation failed");
    }
    
    return shared_secret;
}

// ML-KEM-768 functions
std::pair<std::vector<uint8_t>, std::vector<uint8_t>> keygen_768() {
    OQS_KEM_Wrapper kem(OQS_KEM_alg_ml_kem_768);
    
    std::vector<uint8_t> public_key(kem.get()->length_public_key);
    std::vector<uint8_t> secret_key(kem.get()->length_secret_key);
    
    OQS_STATUS status = OQS_KEM_keypair(kem.get(), public_key.data(), secret_key.data());
    if (status != OQS_SUCCESS) {
        throw std::runtime_error("ML-KEM-768 keypair generation failed");
    }
    
    return {public_key, secret_key};
}

std::pair<std::vector<uint8_t>, std::vector<uint8_t>> encaps_768(const std::vector<uint8_t>& public_key) {
    OQS_KEM_Wrapper kem(OQS_KEM_alg_ml_kem_768);
    
    if (public_key.size() != kem.get()->length_public_key) {
        throw std::invalid_argument("Invalid public key size for ML-KEM-768");
    }
    
    std::vector<uint8_t> ciphertext(kem.get()->length_ciphertext);
    std::vector<uint8_t> shared_secret(kem.get()->length_shared_secret);
    
    OQS_STATUS status = OQS_KEM_encaps(
        kem.get(),
        ciphertext.data(),
        shared_secret.data(),
        public_key.data()
    );
    
    if (status != OQS_SUCCESS) {
        throw std::runtime_error("ML-KEM-768 encapsulation failed");
    }
    
    return {ciphertext, shared_secret};
}

std::vector<uint8_t> decaps_768(const std::vector<uint8_t>& secret_key, const std::vector<uint8_t>& ciphertext) {
    OQS_KEM_Wrapper kem(OQS_KEM_alg_ml_kem_768);
    
    if (secret_key.size() != kem.get()->length_secret_key) {
        throw std::invalid_argument("Invalid secret key size for ML-KEM-768");
    }
    
    if (ciphertext.size() != kem.get()->length_ciphertext) {
        throw std::invalid_argument("Invalid ciphertext size for ML-KEM-768");
    }
    
    std::vector<uint8_t> shared_secret(kem.get()->length_shared_secret);
    
    OQS_STATUS status = OQS_KEM_decaps(
        kem.get(),
        shared_secret.data(),
        ciphertext.data(),
        secret_key.data()
    );
    
    if (status != OQS_SUCCESS) {
        throw std::runtime_error("ML-KEM-768 decapsulation failed");
    }
    
    return shared_secret;
}

// ML-KEM-1024 functions
std::pair<std::vector<uint8_t>, std::vector<uint8_t>> keygen_1024() {
    OQS_KEM_Wrapper kem(OQS_KEM_alg_ml_kem_1024);
    
    std::vector<uint8_t> public_key(kem.get()->length_public_key);
    std::vector<uint8_t> secret_key(kem.get()->length_secret_key);
    
    OQS_STATUS status = OQS_KEM_keypair(kem.get(), public_key.data(), secret_key.data());
    if (status != OQS_SUCCESS) {
        throw std::runtime_error("ML-KEM-1024 keypair generation failed");
    }
    
    return {public_key, secret_key};
}

std::pair<std::vector<uint8_t>, std::vector<uint8_t>> encaps_1024(const std::vector<uint8_t>& public_key) {
    OQS_KEM_Wrapper kem(OQS_KEM_alg_ml_kem_1024);
    
    if (public_key.size() != kem.get()->length_public_key) {
        throw std::invalid_argument("Invalid public key size for ML-KEM-1024");
    }
    
    std::vector<uint8_t> ciphertext(kem.get()->length_ciphertext);
    std::vector<uint8_t> shared_secret(kem.get()->length_shared_secret);
    
    OQS_STATUS status = OQS_KEM_encaps(
        kem.get(),
        ciphertext.data(),
        shared_secret.data(),
        public_key.data()
    );
    
    if (status != OQS_SUCCESS) {
        throw std::runtime_error("ML-KEM-1024 encapsulation failed");
    }
    
    return {ciphertext, shared_secret};
}

std::vector<uint8_t> decaps_1024(const std::vector<uint8_t>& secret_key, const std::vector<uint8_t>& ciphertext) {
    OQS_KEM_Wrapper kem(OQS_KEM_alg_ml_kem_1024);
    
    if (secret_key.size() != kem.get()->length_secret_key) {
        throw std::invalid_argument("Invalid secret key size for ML-KEM-1024");
    }
    
    if (ciphertext.size() != kem.get()->length_ciphertext) {
        throw std::invalid_argument("Invalid ciphertext size for ML-KEM-1024");
    }
    
    std::vector<uint8_t> shared_secret(kem.get()->length_shared_secret);
    
    OQS_STATUS status = OQS_KEM_decaps(
        kem.get(),
        shared_secret.data(),
        ciphertext.data(),
        secret_key.data()
    );
    
    if (status != OQS_SUCCESS) {
        throw std::runtime_error("ML-KEM-1024 decapsulation failed");
    }
    
    return shared_secret;
}

PYBIND11_MODULE(postquantume, m) {
    m.doc() = R"pbdoc(
        ML-KEM (FIPS 203) Post-Quantum KEM Python Bindings
        ---------------------------------------------------
        
        Python bindings for ML-KEM using liboqs (Open Quantum Safe).
        ML-KEM is the NIST-standardized post-quantum key encapsulation
        mechanism based on CRYSTALS-Kyber.
        
        Available functions:
            - keygen_512()  -> (public_key, secret_key)
            - encaps_512(pk) -> (ciphertext, shared_secret)
            - decaps_512(sk, ct) -> shared_secret
            
            - keygen_768()  -> (public_key, secret_key)
            - encaps_768(pk) -> (ciphertext, shared_secret)
            - decaps_768(sk, ct) -> shared_secret
            
            - keygen_1024()  -> (public_key, secret_key)
            - encaps_1024(pk) -> (ciphertext, shared_secret)
            - decaps_1024(sk, ct) -> shared_secret
    )pbdoc";
    
    // ML-KEM-512 functions (NIST Level 1)
    m.def("keygen_512", &keygen_512, R"pbdoc(
        Generate an ML-KEM-512 keypair.
        
        Returns:
            tuple: (public_key, secret_key) as bytes objects
        
        Example:
            >>> pk, sk = keygen_512()
            >>> len(pk), len(sk)
            (800, 1632)
    )pbdoc");
    
    m.def("encaps_512", &encaps_512, 
        py::arg("public_key"),
        R"pbdoc(
        Encapsulate a shared secret using ML-KEM-512.
        
        Args:
            public_key (bytes): 800-byte public key
        
        Returns:
            tuple: (ciphertext, shared_secret) as bytes objects
        
        Example:
            >>> pk, sk = keygen_512()
            >>> ct, ss = encaps_512(pk)
            >>> len(ct), len(ss)
            (768, 32)
    )pbdoc");
    
    m.def("decaps_512", &decaps_512, 
        py::arg("secret_key"), 
        py::arg("ciphertext"),
        R"pbdoc(
        Decapsulate to recover the shared secret using ML-KEM-512.
        
        Args:
            secret_key (bytes): 1632-byte secret key
            ciphertext (bytes): 768-byte ciphertext
        
        Returns:
            bytes: 32-byte shared secret
        
        Example:
            >>> pk, sk = keygen_512()
            >>> ct, ss1 = encaps_512(pk)
            >>> ss2 = decaps_512(sk, ct)
            >>> ss1 == ss2
            True
    )pbdoc");
    
    // ML-KEM-768 functions (NIST Level 3 - Recommended)
    m.def("keygen_768", &keygen_768, R"pbdoc(
        Generate an ML-KEM-768 keypair.
        
        Returns:
            tuple: (public_key, secret_key) as bytes objects
        
        Example:
            >>> pk, sk = keygen_768()
            >>> len(pk), len(sk)
            (1184, 2400)
    )pbdoc");
    
    m.def("encaps_768", &encaps_768, 
        py::arg("public_key"),
        R"pbdoc(
        Encapsulate a shared secret using ML-KEM-768.
        
        Args:
            public_key (bytes): 1184-byte public key
        
        Returns:
            tuple: (ciphertext, shared_secret) as bytes objects
    )pbdoc");
    
    m.def("decaps_768", &decaps_768, 
        py::arg("secret_key"), 
        py::arg("ciphertext"),
        R"pbdoc(
        Decapsulate to recover the shared secret using ML-KEM-768.
        
        Args:
            secret_key (bytes): 2400-byte secret key
            ciphertext (bytes): 1088-byte ciphertext
        
        Returns:
            bytes: 32-byte shared secret
    )pbdoc");
    
    // ML-KEM-1024 functions (NIST Level 5)
    m.def("keygen_1024", &keygen_1024, R"pbdoc(
        Generate an ML-KEM-1024 keypair.
        
        Returns:
            tuple: (public_key, secret_key) as bytes objects
        
        Example:
            >>> pk, sk = keygen_1024()
            >>> len(pk), len(sk)
            (1568, 3168)
    )pbdoc");
    
    m.def("encaps_1024", &encaps_1024, 
        py::arg("public_key"),
        R"pbdoc(
        Encapsulate a shared secret using ML-KEM-1024.
        
        Args:
            public_key (bytes): 1568-byte public key
        
        Returns:
            tuple: (ciphertext, shared_secret) as bytes objects
    )pbdoc");
    
    m.def("decaps_1024", &decaps_1024, 
        py::arg("secret_key"), 
        py::arg("ciphertext"),
        R"pbdoc(
        Decapsulate to recover the shared secret using ML-KEM-1024.
        
        Args:
            secret_key (bytes): 3168-byte secret key
            ciphertext (bytes): 1568-byte ciphertext
        
        Returns:
            bytes: 32-byte shared secret
    )pbdoc");
    
    // Export constants
    m.attr("MLKEM512_PUBLICKEY_BYTES") = OQS_KEM_ml_kem_512_length_public_key;
    m.attr("MLKEM512_SECRETKEY_BYTES") = OQS_KEM_ml_kem_512_length_secret_key;
    m.attr("MLKEM512_CIPHERTEXT_BYTES") = OQS_KEM_ml_kem_512_length_ciphertext;
    m.attr("MLKEM512_SHARED_SECRET_BYTES") = OQS_KEM_ml_kem_512_length_shared_secret;
    
    m.attr("MLKEM768_PUBLICKEY_BYTES") = OQS_KEM_ml_kem_768_length_public_key;
    m.attr("MLKEM768_SECRETKEY_BYTES") = OQS_KEM_ml_kem_768_length_secret_key;
    m.attr("MLKEM768_CIPHERTEXT_BYTES") = OQS_KEM_ml_kem_768_length_ciphertext;
    m.attr("MLKEM768_SHARED_SECRET_BYTES") = OQS_KEM_ml_kem_768_length_shared_secret;
    
    m.attr("MLKEM1024_PUBLICKEY_BYTES") = OQS_KEM_ml_kem_1024_length_public_key;
    m.attr("MLKEM1024_SECRETKEY_BYTES") = OQS_KEM_ml_kem_1024_length_secret_key;
    m.attr("MLKEM1024_CIPHERTEXT_BYTES") = OQS_KEM_ml_kem_1024_length_ciphertext;
    m.attr("MLKEM1024_SHARED_SECRET_BYTES") = OQS_KEM_ml_kem_1024_length_shared_secret;
    
    // Version info
#ifdef VERSION_INFO
    m.attr("__version__") = MACRO_STRINGIFY(VERSION_INFO);
#else
    m.attr("__version__") = "dev";
#endif
    
    // liboqs version
    m.attr("__liboqs_version__") = OQS_VERSION_TEXT;
}