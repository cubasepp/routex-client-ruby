# frozen_string_literal: true

require_relative "test_helper"

class ClientCoreTest < Minitest::Test
  # Seals by prefixing, so the core's header and body handling can be checked
  # without a TEE.
  class FakeSettlement
    Settled = Struct.new(:session_id, :system_version)

    attr_reader :transport

    def initialize(transport) = @transport = transport
    def base_url = "https://routex.invalid"
    def settle(_headers) = Settled.new("session-1", nil)
    def seal(plaintext) = "sealed:#{plaintext}"

    def unseal(ciphertext)
      raise Routex::ChaChaBox::DecryptError, "not sealed" unless ciphertext.start_with?("sealed:")

      ciphertext.delete_prefix("sealed:")
    end
  end

  class QueueTransport
    def initialize(*responses) = @responses = responses

    def execute(**)
      response = @responses.shift
      raise Routex::TransportError, "connection refused" if response == :fail

      response
    end
  end

  def response(status, body, trace_id: nil)
    headers = trace_id ? { "yaxi-trace-id" => Base64.strict_encode64("sealed:#{trace_id}") } : {}
    Routex::HttpResponse.new(status: status, headers: headers, body: "sealed:#{body}")
  end

  def core(transport) = Routex::ClientCore.new { FakeSettlement.new(transport) }

  def test_captures_the_trace_id_of_an_error_response
    subject = core(QueueTransport.new(response(200, "{}", trace_id: "t-1"),
                                      response(401, JSON.generate(TicketError: {}), trace_id: "t-2")))
    subject.request(ticket: nil, path: "a")
    assert_equal "t-1", subject.trace_id

    assert_raises(Routex::TicketError) { subject.request(ticket: nil, path: "b") }
    assert_equal "t-2", subject.trace_id
  end

  # routex-client-lua 0.5.1 / routex-client-kotlin 0.9.1: the trace id is reset
  # with every request, so a request without a response leaves none behind.
  def test_resets_the_trace_id_with_every_request
    subject = core(QueueTransport.new(response(200, "{}", trace_id: "t-1"), :fail, response(200, "{}")))
    subject.request(ticket: nil, path: "a")
    assert_equal "t-1", subject.trace_id

    assert_raises(Routex::TransportError) { subject.request(ticket: nil, path: "b") }
    assert_nil subject.trace_id

    subject.request(ticket: nil, path: "c")
    assert_nil subject.trace_id
  end
end
