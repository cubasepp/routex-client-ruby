# frozen_string_literal: true

require_relative "test_helper"

class ChaChaBoxTest < Minitest::Test
  Box = Routex::ChaChaBox
  MlKem = Routex::Crypto::MlKem768

  EPHEMERAL_SECRET = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
  RECIPIENT_SECRET = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
  PLAINTEXT = '{"publicKey":"AAA","sessionId":"s-1"}'

  # Produced by the upstream Kotlin ChaChaBox.sealV1 running on BouncyCastle with
  # the ephemeral key above injected. Since routex-client-kotlin 0.9.1 every box
  # carries a leading version byte; this is the V1 body after it.
  BOUNCYCASTLE_SEALED_V1_BODY =
    "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a" \
    "6e457b14d031146b520f99a564d6b7f2ae9908ef3a6c537aee924abb6425ab64" \
    "bbd95a95850e947aee6fb815bf5ae28c67e73a44df"

  REFERENCE = JSON.parse(File.read(File.join(TestHelpers::FIXTURES, "chacha_box", "v2-reference.json")))

  def setup
    @ephemeral = Box::Keys.from_bytes(unhex(EPHEMERAL_SECRET))
    @recipient_v1 = Box::Keys.from_bytes(unhex(RECIPIENT_SECRET))
    @recipient = Box.generate_keys
  end

  # -- V1 ------------------------------------------------------------------------

  def test_v1_seal_matches_bouncycastle_byte_for_byte
    sealed = Box.seal_with_ephemeral(@ephemeral, @recipient_v1.public_key, PLAINTEXT)
    assert_equal "01#{BOUNCYCASTLE_SEALED_V1_BODY}", hex(sealed)
  end

  def test_v1_unseals_a_bouncycastle_ciphertext
    assert_equal PLAINTEXT, Box.unseal(@recipient_v1, unhex("01#{BOUNCYCASTLE_SEALED_V1_BODY}"))
  end

  def test_v1_seals_to_raw_public_key_bytes
    sealed = Box.seal(@recipient_v1.public, PLAINTEXT)
    assert_equal Box::VERSION_1, sealed.getbyte(0)
    assert_equal PLAINTEXT, Box.unseal(@recipient_v1, sealed)
  end

  def test_v1_rejects_a_tampered_ciphertext
    sealed = unhex("01#{BOUNCYCASTLE_SEALED_V1_BODY}")
    sealed.setbyte(41, sealed.getbyte(41) ^ 0xFF)
    assert_raises(Box::DecryptError) { Box.unseal(@recipient_v1, sealed) }
  end

  def test_v1_rejects_a_short_ciphertext
    error = assert_raises(Box::DecryptError) { Box.unseal(@recipient_v1, "\x01" + ("\x00" * 47)) }
    assert_match(/too short/, error.message)
  end

  def test_v1_key_refuses_a_v2_box
    error = assert_raises(Box::UnsupportedVersionError) { Box.unseal(@recipient_v1, "\x02" + ("\x00" * 2000)) }
    assert_equal 2, error.version
  end

  # -- V2 ------------------------------------------------------------------------

  def test_generated_keys_are_v2
    assert_equal Box::VERSION_2, @recipient.version
    assert_equal 96, @recipient.to_bytes.bytesize
    assert_equal 1216, @recipient.public_key.to_bytes.bytesize
    assert_equal @recipient.public, Routex::Crypto.x25519_public_key(@recipient.secret)
  end

  def test_v2_round_trip
    sealed = Box.seal(@recipient.public_key, PLAINTEXT)
    assert_equal Box::VERSION_2, sealed.getbyte(0)
    assert_equal 1 + 1088 + 32 + PLAINTEXT.bytesize + 16, sealed.bytesize
    assert_equal PLAINTEXT, Box.unseal(@recipient, sealed)
  end

  def test_v2_seals_to_raw_public_key_bytes
    sealed = Box.seal(@recipient.public_key.to_bytes, PLAINTEXT)
    assert_equal PLAINTEXT, Box.unseal(@recipient, sealed)
  end

  def test_restores_keys_from_their_bytes
    restored = Box::Keys.from_bytes(@recipient.to_bytes)
    assert_equal @recipient.public_key, restored.public_key
    assert_equal PLAINTEXT, Box.unseal(restored, Box.seal(@recipient.public_key, PLAINTEXT))
  end

  REFERENCE["cases"].each_with_index do |tc, i|
    define_method(:"test_v2_unseals_reference_fixture_#{i + 1}") do
      keys = Box::Keys.from_bytes(Base64.strict_decode64(tc["secretKey"]))
      assert_equal REFERENCE["plaintext"], Box.unseal(keys, Base64.strict_decode64(tc["chachaBox"]))
    end
  end

  # Built per the wire format, independently of the sealing code under test.
  def test_v2_unseals_a_box_built_per_the_wire_format
    public_key = @recipient.public_key
    ml_kem_ct, ml_kem_ss = MlKem.encapsulate(public_key.ml_kem, "\x07" * 32)
    x25519_ss = Routex::Crypto.x25519_shared_secret(@ephemeral.secret, public_key.x25519)
    info = "\x02".b + ml_kem_ct + @ephemeral.public + public_key.x25519 + public_key.ml_kem
    key = Routex::Crypto.hkdf_blake2b512(x25519_ss + ml_kem_ss, info, 32, salt: "chacha_box_ietf/v2")
    nonce = Routex::Crypto.blake2b_digest(@ephemeral.public + public_key.x25519, 12)
    box = "\x02".b + ml_kem_ct + @ephemeral.public + Routex::Crypto.chacha20_poly1305_encrypt(key, nonce, PLAINTEXT)

    assert_equal box, Box.seal_with_ephemeral(@ephemeral, public_key, PLAINTEXT, ml_kem_randomness: "\x07" * 32)
    assert_equal PLAINTEXT, Box.unseal(@recipient, box)
  end

  # Sealed to the X25519 half of the key, so any fallback to V1 would open it.
  def test_v2_key_refuses_a_v1_box
    v1_box = Box.seal(@recipient.public, PLAINTEXT)
    error = assert_raises(Box::UnsupportedVersionError) { Box.unseal(@recipient, v1_box) }
    assert_equal "unsupported chacha box version 0x01", error.message
  end

  def test_v2_fails_on_tampering
    sealed = Box.seal(@recipient.public_key, PLAINTEXT)
    flipped = flip(sealed, 0)
    assert_raises(Box::UnsupportedVersionError) { Box.unseal(@recipient, flipped) }
    # ML-KEM ciphertext, ephemeral X25519 key, AEAD ciphertext, AEAD tag
    [1, 1 + 1088, 1 + 1088 + 32, sealed.bytesize - 1].each do |position|
      assert_raises(Box::DecryptError, "position #{position}") { Box.unseal(@recipient, flip(sealed, position)) }
    end
  end

  def test_v2_fails_on_truncation
    sealed = Box.seal(@recipient.public_key, PLAINTEXT)
    ["", "\x02\x01\x03\x03\x07", sealed.byteslice(0, 1 + 1088 + 32 + 15), sealed.byteslice(0, sealed.bytesize - 1)]
      .each { |truncated| assert_raises(Box::DecryptError) { Box.unseal(@recipient, truncated) } }
  end

  def test_rejects_an_all_zero_x25519_shared_secret
    zero = Box::PublicKey.new("\x00" * 32, @recipient.public_key.ml_kem)
    assert_raises(Routex::SealingError) { Box.seal(zero, PLAINTEXT) }
  end

  def test_rejects_an_invalid_ml_kem_public_key
    # Sets the first 12-bit coefficient to 0xfff, beyond the modulus q = 3329
    bytes = @recipient.public_key.to_bytes
    bytes.setbyte(32, 0xFF)
    bytes.setbyte(33, bytes.getbyte(33) | 0x0F)
    assert_raises(ArgumentError) { Box::PublicKey.from_bytes(bytes) }
  end

  def test_rejects_keys_of_invalid_length
    [0, 31, 33, 1215, 1217].each do |length|
      error = assert_raises(ArgumentError) { Box::PublicKey.from_bytes("\x00" * length) }
      assert_match(/invalid length of #{length} bytes/, error.message)
    end
    [0, 31, 33, 95, 97].each do |length|
      assert_raises(ArgumentError) { Box::Keys.from_bytes("\x00" * length) }
    end
  end

  private

  def flip(bytes, position)
    copy = bytes.dup
    copy.setbyte(position, copy.getbyte(position) ^ 1)
    copy
  end
end
