# frozen_string_literal: true

require "base64"
require "json"
require_relative "account_reference"
require_relative "client_core"
require_relative "discovery"
require_relative "response"
require_relative "settlement"
require_relative "transport"
require_relative "version"

module Routex
  # Client for the interactive Open Banking services.
  #
  # A service call returns either a Result or an interrupt. Resolve interrupts
  # with respond_*/confirm_* and repeat until #result? is true:
  #
  #   response = client.accounts(ticket, credentials: credentials,
  #                              fields: [Routex::Client::AccountField::IBAN])
  #   until response.result?
  #     response =
  #       case response
  #       when Routex::Dialog then
  #         if response.confirmation?
  #           client.confirm_accounts(ticket, response.input_context)
  #         else
  #           client.respond_accounts(ticket, response.input_context, answer)
  #         end
  #       when Routex::Redirect then
  #         visit(response.url)
  #         client.confirm_accounts(ticket, response.context)
  #       when Routex::RedirectHandle then
  #         url = client.register_redirect_uri(ticket, response.handle, "myapp://cb")
  #         visit(url)
  #         client.confirm_accounts(ticket, response.context)
  #       end
  #   end
  class Client
    include Discovery

    PRODUCTION_URL = "https://api.yaxi.tech"
    INTEGRATION_URL = "https://integration.yaxi.tech"

    SERVICE_PATHS = {
      accounts: "accounts",
      balances: "balances",
      transactions: "transactions",
      standing_orders: "standing-orders",
      transfer: "transfer",
      collect_payment: "collect-payment"
    }.freeze

    # Values for the accounts service's `fields:`.
    module AccountField
      IBAN = "Iban"
      NUMBER = "Number"
      MASKED_PAN = "MaskedPan"
      BIC = "Bic"
      BANK_CODE = "BankCode"
      CURRENCY = "Currency"
      NAME = "Name"
      DISPLAY_NAME = "DisplayName"
      OWNER_NAME = "OwnerName"
      PRODUCT_NAME = "ProductName"
      STATUS = "Status"
      TYPE = "Type"
      ALL = [IBAN, NUMBER, MASKED_PAN, BIC, BANK_CODE, CURRENCY, NAME, DISPLAY_NAME,
             OWNER_NAME, PRODUCT_NAME, STATUS, TYPE].freeze
    end

    module PaymentProduct
      ALL = %w[
        SepaCreditTransfer SepaInstantCreditTransfer DefaultSepaCreditTransfer
        CrossBorderCreditTransfer DomesticCreditTransfer DomesticInstantCreditTransfer
      ].freeze
    end

    module ChargeBearer
      BORNE_BY_DEBTOR = "DEBT"
      BORNE_BY_CREDITOR = "CRED"
      SHARED = "SHAR"
      FOLLOWING_SERVICE_LEVEL = "SLEV"
    end

    attr_reader :core

    # Pass `core:` to supply your own ClientCore -- useful for tests and for
    # routing through an existing connection pool.
    def initialize(base_url: PRODUCTION_URL, transport: Transport.new,
                   requirements: Requirements::DEFAULT,
                   signing_keys: YaxiSystemVersionKeys::DEFAULT,
                   core: nil)
      @core = core || ClientCore.new do
        Settlement.new(base_url: base_url, transport: transport,
                       requirements: requirements, signing_keys: signing_keys)
      end
    end

    def redirect_uri=(uri)
      @core.redirect_uri = uri
    end

    SERVICE_PATHS.each do |name, path|
      # Answer a Dialog that asked for input (a TAN, a selected option's key).
      define_method(:"respond_#{name}") do |ticket, context, response|
        call(ticket, "#{path}/response",
             { context: Base64.strict_encode64(context), response: response })
      end

      # Confirm a decoupled SCA, a completed redirect, or a poll.
      define_method(:"confirm_#{name}") do |ticket, context|
        call(ticket, "#{path}/confirmation", { context: Base64.strict_encode64(context) })
      end
    end

    # accounts, balances and transactions take either `credentials:` or the
    # `connection_data:` of an earlier Result. With `connection_data:` the service
    # cannot ask the user anything: where it would need to, it raises
    # InterruptError instead of returning a Dialog or Redirect. Recover by running
    # the user through a request with `credentials:` and persisting the
    # connection data its Result returns.
    def accounts(ticket, credentials: nil, connection_data: nil, session: nil,
                 recurring_consents: false, fields: nil, filter: nil)
      call(ticket, "accounts/service",
           access_body(credentials, connection_data, session, recurring_consents,
                       fields: fields || [], filter: filter))
    end

    # `accounts:` is a list of account references; see AccountReference.
    def balances(ticket, accounts:, credentials: nil, connection_data: nil, session: nil,
                 recurring_consents: false)
      call(ticket, "balances/service",
           access_body(credentials, connection_data, session, recurring_consents,
                       accounts: accounts.map { |account| AccountReference.normalize(account) }))
    end

    def transactions(ticket, credentials: nil, connection_data: nil, session: nil, recurring_consents: false)
      call(ticket, "transactions/service",
           access_body(credentials, connection_data, session, recurring_consents))
    end

    # Standing orders always need credentials; there is no connection_data variant.
    def standing_orders(ticket, credentials:, session: nil, recurring_consents: false)
      raise ArgumentError, "credentials must be given" if credentials.nil?

      call(ticket, "standing-orders/service", service_body(credentials, session, recurring_consents))
    end

    def collect_payment(ticket, credentials:, account: nil, session: nil, recurring_consents: false)
      call(ticket, "collect-payment/service",
           service_body(credentials, session, recurring_consents, account: account))
    end

    def transfer(ticket, credentials:, details:, product: nil, debtor_account: nil,
                 debtor_name: nil, requested_execution_date: nil,
                 session: nil, recurring_consents: false)
      call(ticket, "transfer/service",
           service_body(credentials, session, recurring_consents,
                        product: product,
                        debtorAccount: debtor_account,
                        debtorName: debtor_name,
                        requestedExecutionDate: format_date(requested_execution_date),
                        details: details))
    end

    # Exchange a RedirectHandle for the URL to send the user to.
    def register_redirect_uri(ticket, handle, redirect_uri)
      body = JSON.generate(handle: handle, redirectUri: redirect_uri)
      json = JSON.parse(@core.request(ticket: ticket, path: "redirects", body: body))
      json["redirectUrl"] or raise ResponseError, "expected redirectUrl in response"
    end

    private

    def call(ticket, path, body)
      Response.parse(@core.request(ticket: ticket, path: path, body: JSON.generate(body)))
    end

    # The envelope every service call shares. `connectionData`, `session` and
    # `recurringConsents` are always present -- explicit null rather than an
    # omitted key -- which is what the services expect.
    def service_body(credentials, session, recurring_consents, **extra)
      credentials = normalize_credentials(credentials)
      {
        credentials: credentials,
        session: session && Base64.strict_encode64(session),
        recurringConsents: recurring_consents || false
      }.merge(compact(extra))
    end

    # With connection data there are no credentials and no recurringConsents:
    # the consent is the one the connection data carries.
    def access_body(credentials, connection_data, session, recurring_consents, **extra)
      if credentials
        raise ArgumentError, "credentials and connection_data are mutually exclusive" if connection_data

        return service_body(credentials, session, recurring_consents, **extra)
      end
      raise ArgumentError, "either credentials or connection_data must be given" if connection_data.nil?

      {
        connectionData: Base64.strict_encode64(connection_data),
        session: session && Base64.strict_encode64(session)
      }.merge(compact(extra))
    end

    def normalize_credentials(credentials)
      credentials = credentials.transform_keys(&:to_sym)
      connection_data = credentials[:connection_data] || credentials[:connectionData]
      body = {
        connectionId: credentials[:connection_id] || credentials[:connectionId],
        connectionData: connection_data && Base64.strict_encode64(connection_data)
      }
      body[:userId] = credentials[:user_id] || credentials[:userId] if credentials[:user_id] || credentials[:userId]
      body[:password] = credentials[:password] if credentials[:password]
      body
    end

    def format_date(value)
      return nil if value.nil?
      return value if value.is_a?(String)

      value.strftime("%Y-%m-%d")
    end

    def compact(hash) = hash.reject { |_, value| value.nil? }
  end
end
