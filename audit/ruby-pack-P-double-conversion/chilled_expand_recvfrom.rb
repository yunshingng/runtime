# Intentionally no frozen_string_literal comment: +buffer+ must be a chilled literal.
require "socket"

UTF32 = Encoding.find("UTF-32BE")
raise "UTF-32BE encoding not loaded" unless UTF32.name == "UTF-32BE"

Warning[:deprecated] = true
$VERBOSE = false
$buffer = eval('$buffer = ""')
$mutate_buffer = true

module ChilledBufferMutation
  def warn(message, **kwargs)
    if $mutate_buffer
      $mutate_buffer = false
      $buffer.force_encoding(UTF32)
      $stderr.puts("UDP_WARN_HOOK_CHANGED_ENCODING=#{$buffer.encoding}")
      return nil
    end
    super
  end
end

Warning.singleton_class.prepend(ChilledBufferMutation)

server = UDPSocket.new
server.bind("127.0.0.1", 0)
port = server.addr[1]
sender = UDPSocket.new

# 4087-byte datagram fills the output buffer. The callback changes the chilled
# outbuf from UTF-8 (1-byte terminator) to UTF-32BE (4-byte terminator) while
# rb_str_modify_expand is still running; the resize keeps the old term length.
# rb_str_set_len then writes the wider terminator beyond the allocation.
payload = "D" * 4087
sent = sender.send(payload, 0, "127.0.0.1", port)
raise "send failed: #{sent}" unless sent == payload.bytesize

puts "buffer_before=#{ $buffer.bytesize }"
puts "buffer_encoding_before=#{ $buffer.encoding }"
puts "datagram_size=#{payload.bytesize}"
puts "CALLING_SOCKET_RECV"

result = server.recv(payload.bytesize, 0, $buffer)

puts "result_bytesize=#{result.bytesize}"
puts "result_encoding=#{result.encoding}"
raise "Warning.warn callback was not invoked" if $mutate_buffer
raise "output buffer encoding was not changed" unless $buffer.encoding == UTF32
puts "RESULT=RECVFROM_RETURNED"
server.close
sender.close
