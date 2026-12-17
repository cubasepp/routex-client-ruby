# frozen_string_literal: true

require_relative "test_helper"

# Vectors from NIST ACVP, C2SP CCTV and RustCrypto, as collected by
# routex-client-lua (see test/fixtures/ml_kem/PROVENANCE.md).
class MlKem768Test < Minitest::Test
  MlKem = Routex::Crypto::MlKem768
  Keccak = Routex::Crypto::Keccak

  def self.fixture(name)
    JSON.parse(File.read(File.join(TestHelpers::FIXTURES, "ml_kem", "ml-kem-768-#{name}.json")))
  end

  ACVP = fixture("acvp")
  CCTV = fixture("cctv")
  RUSTCRYPTO = fixture("rustcrypto")

  ACVP["keyGen"].each do |tc|
    define_method(:"test_acvp_key_gen_#{tc["tcId"]}") do
      ek, dk = MlKem.key_pair_from_seed(unhex(tc["d"]) + unhex(tc["z"]))
      assert_equal tc["ek"].downcase, hex(ek)
      assert_equal tc["dk"].downcase, hex(dk)
    end
  end

  ACVP["encapsulation"].each do |tc|
    define_method(:"test_acvp_encapsulation_#{tc["tcId"]}") do
      c, k = MlKem.encapsulate(unhex(tc["ek"]), unhex(tc["m"]))
      assert_equal tc["c"].downcase, hex(c)
      assert_equal tc["k"].downcase, hex(k)
    end
  end

  ACVP["decapsulation"].each do |tc|
    define_method(:"test_acvp_decapsulation_#{tc["tcId"]}") do
      assert_equal tc["k"].downcase, hex(MlKem.decapsulate(unhex(tc["dk"]), unhex(tc["c"])))
    end
  end

  ACVP["encapsulationKeyCheck"].each do |tc|
    define_method(:"test_acvp_encapsulation_key_check_#{tc["tcId"]}") do
      ek = unhex(tc["ek"])
      assert_equal tc["testPassed"], MlKem.valid_encapsulation_key?(ek)
      if tc["testPassed"]
        MlKem.encapsulate(ek, "\x00" * 32)
      else
        assert_raises(MlKem::Error) { MlKem.encapsulate(ek, "\x00" * 32) }
      end
    end
  end

  ACVP["decapsulationKeyCheck"].each do |tc|
    define_method(:"test_acvp_decapsulation_key_check_#{tc["tcId"]}") do
      dk = unhex(tc["dk"])
      c = "\x00" * MlKem::CIPHERTEXT_SIZE
      if tc["testPassed"]
        MlKem.decapsulate(dk, c)
      else
        assert_raises(MlKem::Error) { MlKem.decapsulate(dk, c) }
      end
    end
  end

  def test_cctv_strcmp
    v = CCTV["strcmp"]
    assert_equal v["K"].downcase, hex(MlKem.decapsulate(unhex(v["dk"]), unhex(v["c"])))
  end

  # Key generation is not covered: these keys predate FIPS 203's domain separation.
  def test_cctv_unlucky_sample
    v = CCTV["unluckysample"]
    c, k = MlKem.encapsulate(unhex(v["ek"]), unhex(v["m"]))
    assert_equal v["c"].downcase, hex(c)
    assert_equal v["K"].downcase, hex(k)
    assert_equal v["K"].downcase, hex(MlKem.decapsulate(unhex(v["dk"]), c))
  end

  def test_cctv_modulus
    CCTV["modulus"].each do |ek|
      refute MlKem.valid_encapsulation_key?(unhex(ek))
      assert_raises(MlKem::Error) { MlKem.encapsulate(unhex(ek), "\x00" * 32) }
    end
  end

  RUSTCRYPTO["cases"].each_with_index do |tc, i|
    define_method(:"test_rustcrypto_case_#{i + 1}") do
      ek, dk = MlKem.key_pair_from_seed(unhex(tc["seed"]))
      assert_equal tc["ek"].downcase, hex(ek)
      assert_equal tc["dkSha3_256"].downcase, hex(OpenSSL::Digest.digest("SHA3-256", dk))

      c, k = MlKem.encapsulate(ek, unhex(tc["m"]))
      assert_equal tc["c"].downcase, hex(c)
      assert_equal tc["k"].downcase, hex(k)
      assert_equal k, MlKem.decapsulate(dk, c)
      assert_equal tc["rejectedK"].downcase, hex(MlKem.decapsulate(dk, unhex(tc["rejectedC"])))
    end
  end

  # C2SP CCTV's accumulated test, reduced in its number of iterations.
  def test_rustcrypto_accumulated
    rng = Keccak.shake128
    accumulator = Keccak.shake128
    RUSTCRYPTO["accumulated"]["iterations"].times do
      ek, dk = MlKem.key_pair_from_seed(rng.squeeze(64))
      m = rng.squeeze(32)
      random_c = rng.squeeze(MlKem::CIPHERTEXT_SIZE)
      c, k = MlKem.encapsulate(ek, m)
      assert_equal k, MlKem.decapsulate(dk, c)
      [ek, dk, c, k, MlKem.decapsulate(dk, random_c)].each { |part| accumulator.update(part) }
    end
    assert_equal RUSTCRYPTO["accumulated"]["hash"], hex(accumulator.squeeze(32))
  end

  def test_rejects_inputs_of_the_wrong_size
    ek, dk = MlKem.key_pair_from_seed("\x01" * MlKem::SEED_SIZE)
    c, = MlKem.encapsulate(ek, "\x02" * 32)

    assert_raises(MlKem::Error) { MlKem.key_pair_from_seed("\x01" * (MlKem::SEED_SIZE - 1)) }
    assert_raises(MlKem::Error) { MlKem.encapsulate(ek + "\x00", "\x02" * 32) }
    assert_raises(MlKem::Error) { MlKem.encapsulate(ek, "\x02" * 31) }
    assert_raises(MlKem::Error) { MlKem.decapsulate(dk, c.byteslice(1..)) }
    assert_raises(MlKem::Error) { MlKem.decapsulate(dk.byteslice(1..), c) }
    refute MlKem.valid_encapsulation_key?(ek.byteslice(1..))
  end

  def test_rejects_a_decapsulation_key_whose_encapsulation_key_does_not_match_its_hash
    ek, dk = MlKem.key_pair_from_seed("\x01" * MlKem::SEED_SIZE)
    c, = MlKem.encapsulate(ek, "\x02" * 32)
    tampered = dk.dup
    tampered.setbyte(1152, tampered.getbyte(1152) ^ 1)
    error = assert_raises(MlKem::Error) { MlKem.decapsulate(tampered, c) }
    assert_equal "Invalid ML-KEM decapsulation key", error.message
  end
end

class KeccakTest < Minitest::Test
  Keccak = Routex::Crypto::Keccak

  # FIPS 202 / Python hashlib reference values.
  def test_shake128_empty
    assert_equal "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
                 hex(Keccak.shake128_digest("", 32))
  end

  def test_shake256_empty
    assert_equal "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
                 hex(Keccak.shake256_digest("", 32))
  end

  def test_incremental_absorb_and_squeeze_match_one_shot
    one_shot = Keccak.shake128_digest("a" * 400, 500)
    xof = Keccak.shake128.update("a" * 150).update("a" * 250)
    assert_equal one_shot, xof.squeeze(7) + xof.squeeze(300) + xof.squeeze(193)
  end
end
