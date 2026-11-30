# Intentionally no frozen_string_literal comment: +buffer+ must be a chilled literal.
require "socket"

UTF32 = Encoding.find("UTF-32BE")
raise "UTF-32BE must have four-byte minimum characters" unless UTF32.min_char_size == 4
require "openssl"

$buffer = "x"
$mutate_buffer = false

module ChilledBufferMutation
  def warn(message, category: nil, **kwargs)
    if $mutate_buffer && category == :deprecated
      $mutate_buffer = false
      # Change the output String's terminator width after rb_str_modify_expand
      # has already cached TERM_LEN(buffer), but before SSL_read completes.
      $buffer.force_encoding(UTF32)
      return nil
    end
    super
  end
end

Warning.singleton_class.prepend(ChilledBufferMutation)
Warning[:deprecated] = true
$VERBOSE = false

key = OpenSSL::PKey::RSA.new(2048)
cert = OpenSSL::X509::Certificate.new
cert.version = 2
cert.serial = 1
name = OpenSSL::X509::Name.parse("/CN=localhost")
cert.subject = name
cert.issuer = name
cert.public_key = key.public_key
cert.not_before = Time.now - 60
cert.not_after = Time.now + 3600
cert.sign(key, OpenSSL::Digest::SHA256.new)

server_context = OpenSSL::SSL::SSLContext.new
server_context.cert = cert
server_context.key = key

client_context = OpenSSL::SSL::SSLContext.new
client_context.verify_mode = OpenSSL::SSL::VERIFY_NONE

server = TCPServer.new("127.0.0.1", 0)
port = server.addr[1]
payload = "S" * 4096

server_thread = Thread.new do
  raw = server.accept
  ssl = OpenSSL::SSL::SSLSocket.new(raw, server_context)
  ssl.sync_close = true
  ssl.accept
  ssl.write(payload)
  ssl.close
end

raw_client = TCPSocket.new("127.0.0.1", port)
client = OpenSSL::SSL::SSLSocket.new(raw_client, client_context)
client.sync_close = true
client.connect

raise "buffer must still be a chilled short literal" unless $buffer.bytesize == 1
$mutate_buffer = true

# ossl_ssl_read calls rb_str_modify_expand(buffer, len - RSTRING_LEN(buffer))
# when capacity is too small, then SSL_read writes exactly len bytes and
# rb_str_set_len appends a terminator. If the chilled warning handler changes
# the buffer encoding, TERM_LEN grows from 1 to 4 after capacity was allocated.
result = client.read(payload.bytesize, $buffer)

puts "warning_mutation_triggered=#{$mutate_buffer == false}"
puts "result_bytesize=#{result.bytesize}"
puts "result_encoding=#{result.encoding}"
puts "RESULT=SSL_READ_RETURNED"
server_thread.join
client.close
server.close
