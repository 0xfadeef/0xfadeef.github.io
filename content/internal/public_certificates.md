<!-- Public key certificates -->

**The problem**: when sharing the public key, the receiver must be sure that the key actually belongs to its supposed owner (someone who is in possession of corresponding private key). Without authentication, the receiver is not able to identify the person or entity at the other end of the communication channel, which makes key exchange susceptible to MITM attacks. The attacker, which can monitor and alter the messages between communicating parties, can spoof the identity of the sender by replacing their public key with the one the attacker holds the ownership of.

---

*Certificate* is an electronic document used to prove the validity of a public key. It creates a link between the key and the entity that owns that key through a digital signature.

Format specifications:

* The most common format is [*X.509*](https://en.wikipedia.org/wiki/X.509). It is used in many Internet protocols including TLS/SSL.
* OpenSSH and [PGP](https://users.ece.cmu.edu/~adrian/630-f04/PGP-intro.html#p16)/OpenPGP use their own custom certificate formats.
* There are several other less known formats, e.g., [SPKI/SDSI](https://theworld.com/~cme/html/spki.html).

X.509 standard uses [*ASN.1*](https://en.wikipedia.org/wiki/ASN.1) IDL to define the following structure of public key certificate:
```
Certificate
  Version
  Serial Number
  Signature Algorithm
  Issuer
  Validity
    Not Before
    Not After
  Subject
  Subject Public Key Info
    Public Key Algorithm
    Public-Key
  X509v3 extensions (optional)
    ...
Signature Algorithm
Signature
```

**Re**: The reason why "Signature Algorithm" field is duplicated is to provide protection against algorithm substitution attacks. Brief explanation can be found [here](https://security.stackexchange.com/a/115334) and [here](https://security.stackexchange.com/a/24796).

In summary, X.509 certificate contains:

* identity of *the issuer* (entity that verified certificate's contents)
* identity of *the subject* (the owner of the key)
* *the key* and the algorithm it can be used with
* digital *signature* of the issuer

Certificates are distributed as files. For X.509 certificate files several formats exist:

* [*DER*](https://en.wikipedia.org/wiki/X.690#DER_encoding) (.cer, .der, .crt): ASN.1 standard encoding format.
* [*PEM*](https://en.wikipedia.org/wiki/Privacy-Enhanced_Mail) (.pem, .crt, .key): base64 encoded DER data.
* [PKCS #7](https://en.wikipedia.org/wiki/PKCS_7) (.p7b): ASN.1 data structure which serves as a container for arbitrary signed and/or encrypted data, e.g., X.509 certificate(s). It can be encoded in DER or PEM format.
* [PKCS #12](https://en.wikipedia.org/wiki/PKCS_12) (.pfx, .p12): another ASN.1 container. Commonly used to bundle a private key with its X.509 certificate.

By signing the certificate, the issuer authenticates the binding between public key and its owner (the subject). The issuer acts as [*trusted third party*](https://en.wikipedia.org/wiki/Trusted_third_party). Anyone who uses the certificate can trust the information in that certificate to the same extent that they trust the issuer who signed it.

A special case is a *self-signed* certificates, where the subject and issuer identify the same entity, so that the certificate's signature can be verified with subject's own public key.

---

**Back to the problem**: Receiver obtains the certificate signed by the trusted issuer and verifies the signature using issuer's public key. A valid signature serves as a proof that certificate has not been tampered with and, therefore, certificate's public key does in fact belong to the entity certificate was issued to. Responsible issuer must verify the identity of the subject before issuing the certificate, so the attacker won't be able to acquire certificate under a false identity.

---

There exist several models with different approaches to the choosing of trusted issuer:

* [*Public key infrastructure (PKI)*](https://en.wikipedia.org/wiki/Public_key_infrastructure) —  users apply to the central authority that verifies their identities and issues the certificates. Used in secure network protocols (*SSL/TLS*), encrypted e-mail communication (*S/MIME*), virtual private networks (*VPN*), [code signing](https://en.wikipedia.org/wiki/Code_signing) and many other areas.

* [*Web of Trust*](https://en.wikipedia.org/wiki/Web_of_trust) — users establish trust relationships with each other based on personal knowledge and reputation. Any user can sign another user's certificate if he's willing to vouch for authenticity of another user's public key. Used in *PGP* and [*OpenPGP*](https://www.openpgp.org)-compliant systems.

The integral part of *PKI* is [*Certificate authority (CA)*](https://en.wikipedia.org/wiki/Certificate_authority) — an organization that acts as a trusted issuer and signs, issues and **revokes** the certificates. *CA* can perform identity verifications directly or delegate this task to another organization within *PKI* called *Registration authority (RA)*.

> In essence, the certificate authority is responsible for saying "yes, this person is who they say they are, and we, the CA, certify that".

---

The receiver can trust the subject's public key as long as they trust the issuer and can verify that the public key used to validate the certificate's signature actually belongs to the issuer, which essentially presents the same problem we started with. To confirm the authenticity of the issuer's public key, receiver can rely on another certificate issued by a higher-level CA. This creates a **chain of trust** (aka *certification path*): an ordered list of certificates, where the *Issuer* of each certificate (except the first one) matches the *Subject* of the previous certificate in the list.

**Re**: The receiver should verify that the certificate identifies the intended subject, normally through the *Subject Alternative Name (SAN)* extension or *Common Name (CN)* attribute in the *Subject* field.

The first certificate in the chain is called a *root certificate*. Root certificates are self-signed and serve as [trust anchors](https://en.wikipedia.org/wiki/Trust_anchor), meaning that their trust is not derived, but assumed. Root certificates are trusted because normally they are distributed through secure channels; for example, some web browsers and most operating systems come with a built-in bundle of root certificates.

The last certificate in the chain is called *end-entity (leaf) certificate*. End-entity certificates include a special flag in [Basic Constraints](https://www.rfc-editor.org/info/rfc5280/#section-4.2.1.9) extension, which indicates that the certificate's subject is not a CA and its public key can not be used to verify signatures on other certificates (which effectively marks the end of the chain).

**Re**: Fetch and print server's leaf certificate (without [SNI](https://en.wikipedia.org/wiki/Server_Name_Indication)): `$ openssl s_client example.com:443 </dev/null 2>/dev/null | openssl x509 -text`

**Re**: When establishing SSL connection, the server authenticates itself to the client by presenting its certificate. Normally, the server transmits the entire certificate chain in the `Certificate` [message](https://www.rfc-editor.org/info/rfc9846/#section-4.5.1) sent during the handshake. The chain *may* include the root CA certificate, although it is typically omitted.

---

Let’s walk through the logic again:

1. The certificate serves as a proof that the public key belongs to the certificate's *subject*. When issued, the certificate is digitally signed to protect its integrity.
1. To ensure the certificate is legitimate, we need to verify its signature *and* confirm that it was signed by a trusted party (the certificate's *issuer*), rather than a malicious actor.
1. To confirm that the certificate was signed by its *issuer*, we need to prove that the public key used to verify the signature belongs to the *issuer*.
1. The public key ownership is asserted via another certificate, whose subject is the *issuer*. The  *issuer*'s key is authentic if this second certificate is inherently trusted. Otherwise, goto 1.

Described algorythm is a simplified view on the [certification path validation process](https://en.wikipedia.org/wiki/Certification_path_validation_algorithm), which involves additional checks, such as verifying validity dates on certificates, looking up CRLs, etc.
