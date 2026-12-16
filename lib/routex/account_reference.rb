# frozen_string_literal: true

module Routex
  # Normalises a balances/transactions account reference to its wire shape.
  #
  # A reference is a Hash with exactly one identifier -- `iban`, `number` (an
  # account number that is not an IBAN, e.g. an ISO 20022 BBAN) or `masked_pan`
  # (the masked number of a card account) -- and an optional `currency`. Keys may
  # be Strings or Symbols, snake_case or camelCase.
  module AccountReference
    KEYS = {
      "iban" => "iban", "number" => "number", "masked_pan" => "maskedPan",
      "maskedPan" => "maskedPan", "currency" => "currency"
    }.freeze
    IDENTIFIERS = %w[iban number maskedPan].freeze

    module_function

    def normalize(account)
      out = account.each_with_object({}) do |(key, value), hash|
        name = KEYS.fetch(key.to_s) { raise ArgumentError, "unknown account reference key: #{key}" }
        hash[name] = value unless value.nil?
      end
      identifiers = IDENTIFIERS.count { |name| out.key?(name) }
      raise ArgumentError, "an account reference needs exactly one of iban, number, masked_pan" unless identifiers == 1

      out
    end
  end
end
