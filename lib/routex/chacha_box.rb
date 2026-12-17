# frozen_string_literal: true

require "securerandom"
require_relative "crypto"
require_relative "errors"

module Routex
  # X25519 ephemeral-static ECDH -- combined with ML-KEM-768 for V2 keys -- keyed
  # through HKDF-BLAKE2b-512 into ChaCha20-Poly1305.
  #
  # Every box starts with the recipient key's version byte:
  #
  #   V1: 0x01 || x25519_ephemeral_pk(32) || ciphertext || tag(16)
  #   V2: 0x02 || ml_kem_ct(1088) || x25519_ephemeral_pk(32) || ciphertext || tag(16)
  #
  # V2 keys the AEAD with HKDF(salt "chacha_box_ietf/v2",
  # ikm = x25519_ss || ml_kem_ss,
  # info = 0x02 || ml_kem_ct || eph_pk || recipient_x25519 || recipient_ml_kem_ek).
  # The X25519 secret alone keys a V2 box as strongly as a V1 box, whatever
  # happens to the ML-KEM part.
  #
  # This client always generates V2 keys. It still seals to a V1 server key.
  #
  # Port of settlement/src/commonMain/.../ChaChaBox.kt and ChaChaBoxTypes.kt
  # (routex-client-kotlin 0.9.1) and chacha_box_ietf.lua (routex-client-lua 0.5.1).
  module ChaChaBox
    VERSION_1 = 0x01
    VERSION_2 = 0x02

    X25519_BYTES = Crypto::X25519_KEY_BYTES
    ML_KEM_SEED_BYTES = Crypto::MlKem768::SEED_SIZE
    ML_KEM_PUBLIC_BYTES = Crypto::MlKem768::ENCAPSULATION_KEY_SIZE
    ML_KEM_CIPHERTEXT_BYTES = Crypto::MlKem768::CIPHERTEXT_SIZE
    TAG_BYTES = Crypto::POLY1305_TAG_BYTES
    V2_KDF_SALT = "chacha_box_ietf/v2"

    # A recipient's public key. `ml_kem` is nil for a V1 key.
    class PublicKey
      attr_reader :x25519, :ml_kem

      # Decodes raw key bytes; the length selects the version.
      def self.from_bytes(bytes)
        bytes = bytes.b
        case bytes.bytesize
        when X25519_BYTES
          new(bytes)
        when X25519_BYTES + ML_KEM_PUBLIC_BYTES
          ml_kem = bytes.byteslice(X25519_BYTES, ML_KEM_PUBLIC_BYTES)
          raise ArgumentError, "invalid ML-KEM public key" unless Crypto::MlKem768.valid_encapsulation_key?(ml_kem)

          new(bytes.byteslice(0, X25519_BYTES), ml_kem)
        else
          raise ArgumentError, "public key has an invalid length of #{bytes.bytesize} bytes"
        end
      end

      def initialize(x25519, ml_kem = nil)
        raise ArgumentError, "X25519 public key must be #{X25519_BYTES} bytes" unless x25519.bytesize == X25519_BYTES
        if ml_kem && ml_kem.bytesize != ML_KEM_PUBLIC_BYTES
          raise ArgumentError, "ML-KEM public key must be #{ML_KEM_PUBLIC_BYTES} bytes"
        end

        @x25519 = x25519.b
        @ml_kem = ml_kem&.b
      end

      def version = @ml_kem ? VERSION_2 : VERSION_1
      def to_bytes = @ml_kem ? @x25519 + @ml_kem : @x25519.dup

      def ==(other) = other.is_a?(PublicKey) && other.to_bytes == to_bytes
      alias eql? ==

      def hash = to_bytes.hash
    end

    # The client's key pair. With an `ml_kem_seed` it is a V2 key, without one V1.
    class Keys
      attr_reader :secret, :public, :ml_kem_seed

      # Restores keys from `x25519_secret(32)` (V1) or
      # `x25519_secret(32) || ml_kem_seed(64)` (V2), the layout the Lua client uses.
      def self.from_bytes(bytes)
        bytes = bytes.b
        case bytes.bytesize
        when X25519_BYTES
          secret = bytes
          new(secret: secret, public: Crypto.x25519_public_key(secret))
        when X25519_BYTES + ML_KEM_SEED_BYTES
          secret = bytes.byteslice(0, X25519_BYTES)
          new(secret: secret, public: Crypto.x25519_public_key(secret),
              ml_kem_seed: bytes.byteslice(X25519_BYTES, ML_KEM_SEED_BYTES))
        else
          raise ArgumentError, "secret key has an invalid length of #{bytes.bytesize} bytes"
        end
      end

      def initialize(secret:, public:, ml_kem_seed: nil)
        raise ArgumentError, "X25519 secret key must be #{X25519_BYTES} bytes" unless secret.bytesize == X25519_BYTES
        raise ArgumentError, "X25519 public key must be #{X25519_BYTES} bytes" unless public.bytesize == X25519_BYTES
        if ml_kem_seed && ml_kem_seed.bytesize != ML_KEM_SEED_BYTES
          raise ArgumentError, "ML-KEM seed must be #{ML_KEM_SEED_BYTES} bytes"
        end

        @secret = secret.b
        @public = public.b
        @ml_kem_seed = ml_kem_seed&.b
        @ml_kem_public, @ml_kem_secret = Crypto::MlKem768.key_pair_from_seed(@ml_kem_seed) if @ml_kem_seed
      end

      def version = @ml_kem_seed ? VERSION_2 : VERSION_1
      def public_key = PublicKey.new(@public, @ml_kem_public)
      def to_bytes = @secret + (@ml_kem_seed || "".b)

      # ML-KEM decapsulation key; nil for V1 keys.
      def ml_kem_secret = @ml_kem_secret
    end

    module_function

    def generate_keys
      secret, public_key = Crypto.x25519_generate_key_pair
      Keys.new(secret: secret, public: public_key, ml_kem_seed: SecureRandom.random_bytes(ML_KEM_SEED_BYTES))
    end

    # X25519-only keys: what a V1 peer holds, and the ephemeral key of every box.
    def generate_v1_keys
      secret, public_key = Crypto.x25519_generate_key_pair
      Keys.new(secret: secret, public: public_key)
    end

    # Seals to `recipient` (a PublicKey, or its raw bytes).
    def seal(recipient, plaintext)
      seal_with_ephemeral(generate_v1_keys, recipient, plaintext)
    end

    # Opens a box sealed to `keys`. A key opens boxes of its own version only:
    # a V1-only sender cannot parse a V2 public key, so for a V2 key an older box
    # is a downgrade.
    def unseal(keys, box)
      raise DecryptError, "chacha box is empty" if box.nil? || box.empty?

      version = box.getbyte(0)
      raise UnsupportedVersionError, version unless version == keys.version

      body = box.byteslice(1, box.bytesize - 1)
      plaintext =
        case version
        when VERSION_1 then unseal_v1(keys, body)
        when VERSION_2 then unseal_v2(keys, body)
        end
      plaintext
    rescue OpenSSL::OpenSSLError, Crypto::MlKem768::Error, ArgumentError => e
      raise DecryptError, "chacha box decryption failed: #{e.message}"
    end

    # Exposed so golden vectors can pin the randomness; production callers use
    # #seal. `ml_kem_randomness` is the 32-byte `m` of ML-KEM.Encaps.
    def seal_with_ephemeral(ephemeral, recipient, plaintext, ml_kem_randomness: nil)
      recipient = PublicKey.from_bytes(recipient) unless recipient.is_a?(PublicKey)
      box =
        case recipient.version
        when VERSION_1 then seal_v1(ephemeral, recipient, plaintext)
        else seal_v2(ephemeral, recipient, plaintext, ml_kem_randomness || SecureRandom.random_bytes(32))
        end
      recipient.version.chr + box
    rescue OpenSSL::OpenSSLError, Crypto::MlKem768::Error => e
      raise SealingError, "chacha box sealing failed: #{e.message}"
    end

    # -- V1 ----------------------------------------------------------------------

    def seal_v1(ephemeral, recipient, plaintext)
      shared = Crypto.x25519_shared_secret(ephemeral.secret, recipient.x25519)
      key = Crypto.hkdf_blake2b512(shared, ephemeral.public + recipient.x25519, Crypto::CHACHA_KEY_BYTES)
      ephemeral.public + Crypto.chacha20_poly1305_encrypt(key, nonce(ephemeral.public, recipient.x25519), plaintext)
    end

    def unseal_v1(keys, body)
      check_length!(body, X25519_BYTES + TAG_BYTES)
      ephemeral_public = body.byteslice(0, X25519_BYTES)
      shared = Crypto.x25519_shared_secret(keys.secret, ephemeral_public)
      key = Crypto.hkdf_blake2b512(shared, ephemeral_public + keys.public, Crypto::CHACHA_KEY_BYTES)
      decrypt(key, nonce(ephemeral_public, keys.public), body.byteslice(X25519_BYTES, body.bytesize - X25519_BYTES))
    end

    # -- V2 ----------------------------------------------------------------------

    def seal_v2(ephemeral, recipient, plaintext, ml_kem_randomness)
      ml_kem_ct, ml_kem_shared = Crypto::MlKem768.encapsulate(recipient.ml_kem, ml_kem_randomness)
      x25519_shared = Crypto.x25519_shared_secret(ephemeral.secret, recipient.x25519)
      key = derive_key_v2(x25519_shared, ml_kem_shared, ml_kem_ct, ephemeral.public, recipient)
      ml_kem_ct + ephemeral.public +
        Crypto.chacha20_poly1305_encrypt(key, nonce(ephemeral.public, recipient.x25519), plaintext)
    end

    def unseal_v2(keys, body)
      header = ML_KEM_CIPHERTEXT_BYTES + X25519_BYTES
      check_length!(body, header + TAG_BYTES)
      ml_kem_ct = body.byteslice(0, ML_KEM_CIPHERTEXT_BYTES)
      ephemeral_public = body.byteslice(ML_KEM_CIPHERTEXT_BYTES, X25519_BYTES)
      ml_kem_shared = Crypto::MlKem768.decapsulate(keys.ml_kem_secret, ml_kem_ct)
      x25519_shared = Crypto.x25519_shared_secret(keys.secret, ephemeral_public)
      key = derive_key_v2(x25519_shared, ml_kem_shared, ml_kem_ct, ephemeral_public, keys.public_key)
      decrypt(key, nonce(ephemeral_public, keys.public), body.byteslice(header, body.bytesize - header))
    end

    def derive_key_v2(x25519_shared, ml_kem_shared, ml_kem_ct, ephemeral_public, recipient)
      unless ml_kem_shared.bytesize == Crypto::MlKem768::SHARED_SECRET_SIZE
        raise Crypto::MlKem768::Error, "ML-KEM shared secret must be 32 bytes"
      end

      info = VERSION_2.chr + ml_kem_ct + ephemeral_public + recipient.x25519 + recipient.ml_kem
      Crypto.hkdf_blake2b512(x25519_shared + ml_kem_shared, info, Crypto::CHACHA_KEY_BYTES, salt: V2_KDF_SALT)
    end

    # -- Shared ------------------------------------------------------------------

    def decrypt(key, nonce, ciphertext_with_tag)
      Crypto.chacha20_poly1305_decrypt(key, nonce, ciphertext_with_tag)
    rescue OpenSSL::OpenSSLError, Error => e
      raise DecryptError, "chacha20-poly1305 decryption failed: #{e.message}"
    end

    def check_length!(body, minimum)
      return if body.bytesize >= minimum

      raise DecryptError, "chacha box too short: #{body.bytesize} < #{minimum}"
    end

    def nonce(a, b)
      Crypto.blake2b_digest(a + b, Crypto::NONCE_BYTES)
    end
  end
end
