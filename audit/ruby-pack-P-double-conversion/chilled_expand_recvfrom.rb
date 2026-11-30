# Intentionally no frozen_string_literal comment: +buffer+ must be a chilled literal.
require "socket"

UTF32 = Encoding.find("UTF-32BE")
raise "UTF-32BE must have four-byte minimum characters" unless UTF32.name == "UTF-32BE"

Warning[:deprecated] = true
$VERBOSE = false
$buffer = eval('$buffer = ""')
$mutate_buffer = true

module ChilledBufferMutation
  def warn(message, category: nil, **kwargs)
    if $mutate_buffer && category == :deprecated
      $mutate_buffer = false
      # Reenter String mutation from the chilled-literal warning callback.
      # This changes TERM_LEN from 1 to 4 after rb_str_modify_expand cached it.
      $buffer.force_encoding(UTF32)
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

payload = "D" * 4096
sent = sender.send(payload, 0, "127.0.0.1", port)
raise "send failed: #{sent}" unless sent == payload.bytesize

puts "buffer_before=#{ $buffer.bytesize }"
puts "buffer_encoding_before=#{ $buffer.encoding }"
puts "datagram_size=#{payload.bytesize}"

# BasicSocket#recv(maxlen, flags, outbuf) is the documented API. It calls
# rsock_strbuf(), then recvfrom(2) writes exactly 4096 bytes. rb_str_set_len()
# then writes a terminator using the reentrantly changed UTF-32BE term width.
result = server.recv(payload.bytesize, 0, $buffer)

puts "result_bytesize=#{result.bytesize}"
puts "result_encoding=#{result.encoding}"
raise "Warning.warn callback was not invoked" if $mutate_buffer
raise "output buffer encoding was not changed" unless $buffer.encoding == UTF32
puts "RESULT=RECVFROM_RETURNED"
server.close
sender.close
