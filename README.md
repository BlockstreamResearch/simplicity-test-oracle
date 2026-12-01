# test-oracle

A stand-in oracle for testing contracts that take signed data: a web page, served by GitHub
Pages. It speaks the oracle attestation format v1 and its key certificates, and plays every
key those specifications describe:

- **the oracle**, which signs attestations: a feed (`BTC/USD:2`), a value, a time, a hash of
  its method (`info`) and a nonce, under a tagged SHA-256, with BIP-340;
- **the root**, which a contract commits to, and which certifies the oracle's key, or a
  delegate's;
- **a delegate**, which a root can certify to certify oracle keys in its place.

Its default keys are the specifications' public test keys. Their secrets are published, so
anyone can sign as them: for testing only. Nothing it signs names a chain, so it serves
Simplicity contracts on Bitcoin and on Liquid alike.

## The page

<https://stringhandler.github.io/test-oracle/>

Everything is signed in your browser; the page sends nothing anywhere.

It opens on **What would you like to do?**, with a short account of how the root key, the
oracle's key and a signed price fit together. Each answer is a tab. The simple ones are across
the top: they take a few fields and do the rest.

- **Get a price.** A price, signed, with its certificates, as the `ATTESTATION` and `CHAIN`
  params a contract action takes: the root key certifies the oracle's key itself, or through
  a delegate. Optionally with other params merged in.
- **Test a refusal.** The same params with one thing wrong, which a contract should refuse:
  a corrupted signature, a key nobody certified, a price changed after signing, a nonce, or
  a certificate that is expired, not yet valid, for another feed, of the wrong role, or not
  its issuer's. Or with nothing broken but still wrong for the contract: a week old, dated in
  the future, or for another feed. The page says which check has to refuse each.

The rest are behind the **Advanced** tab, for your own documents, keys and fields:

- **Check or convert.** An attestation and its chain, pasted or just signed, checked under a
  root key, or written as params.
- **Sign a message.** A BIP-340 signature over a message's SHA-256, its tagged hash, or 32
  bytes as they are.
- **By hand.** Every field: one certificate between any two keys with either role, when it
  starts and how long it lasts, one feed or any; attestations with the info, nonce, signer
  and signing randomness you choose; and a **Break it** choice on each.
- **Keys and settings.** Keep the test keys, paste your own secrets, or make random ones.
  Name any feed, or choose a folder to save into.

Every result is shown with a Copy button, and nothing is saved unless you press its Download
button. In Chrome or Edge, choose a folder and that button saves straight into it instead.

How the contract trusts the oracle is one choice for every task: through a root key, through a
root key and a delegate, or by holding the oracle's key itself, with no certificates, where the
params are the `ATTESTATION` alone. Results come as params or as a SimplicityHL witness file,
with types. A price can carry the nonce of one UTXO, given as `txid:vout`.

Secrets are remembered as plain text in the browser, where other pages on the same domain can
read them, and the signing code is not constant-time: use throwaway keys only.

There are two tutorials, each tested against this page. [Add an oracle to a Simplicity
program](https://stringhandler.github.io/test-oracle/docs.html) (`docs.html`) is the simple
case: the program holds the oracle's key and checks one signature. [Certify oracle keys with a
root key](https://stringhandler.github.io/test-oracle/certificates.html) (`certificates.html`)
adds the certificate chain, then covers what a valid signature doesn't prove, Bitcoin and
Liquid, and moving to a real oracle.

To run it from a checkout, serve the directory and open <http://localhost:8402/>:

```sh
npx serve -l 8402        # or any static file server, such as: miniserve --index index.html -p 8402 .
```

## The formats

```
attestation  digest = SHA256(tag || tag || feed_id || value || time || info || nonce)
             tag = SHA256("simplicity-oracle/attestation/v1")
certificate  digest = SHA256(ctag || ctag || subject || role || feed_id || valid_from || valid_until)
             ctag = SHA256("simplicity-oracle/certificate/v1")
```

`feed_id` is the feed's name zero-padded to 32 bytes (all zero in a certificate: any feed);
`value` is 8 bytes, the times 4 and `role` 1, all big-endian; `subject`, `info` and `nonce`
are 32 bytes each. Both digests are signed with BIP-340.

## Tests

```sh
node --test   # the page's signing code, against the specifications' test vectors
```

The page is `index.html`, `style.css`, `app.js` (the forms), the tutorials `docs.html` and
`certificates.html`, and `oracle.js` (the formats and BIP-340, with
no dependencies). GitHub Pages serves the repository's root as it is: there is no build.
