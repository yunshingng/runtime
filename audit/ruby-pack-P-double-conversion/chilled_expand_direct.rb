# Intentionally no frozen_string_literal comment: this must be a chilled literal.
require_relative "expand_outbuf"

$utf32 = Encoding.find("UTF-32BE")
raise "UTF-32BE encoding not loaded" unless $utf32.name == "UTF-32BE"

Warning[:deprecated] = true
$VERBOSE = false
$mutate_buffer = true
$target_encoding = Encoding::BINARY

module ChilledBufferMutation
  def warn(message, **kwargs)
    if $mutate_buffer
      $mutate_buffer = false
      $buffer.force_encoding($target_encoding)
      return nil
    end
    super
  end
end
Warning.singleton_class.prepend(ChilledBufferMutation)

# Safe control: the same reentrant callback changes the encoding to another
# one-byte-terminator encoding. rb_str_set_len should accept the buffer.
$buffer = eval('$buffer = ""')
expand_and_fill($buffer, 4087)
raise "callback did not run in safe control" if $mutate_buffer
raise "safe control did not retain BINARY encoding" unless $buffer.encoding == Encoding::BINARY
puts "CONTROL_ONE_BYTE_TERMINATOR=PASS"

# Trigger: a second chilled literal is changed to UTF-32BE from Warning.warn.
# rb_str_modify_expand cached TERM_LEN=1 before the callback; rb_str_set_len
# later sees TERM_LEN=4 and should hit Ruby's fatal capacity guard.
$buffer = eval('$buffer = ""')
$mutate_buffer = true
$target_encoding = $utf32
puts "TRIGGER=socket-style-output-buffer"
expand_and_fill($buffer, 4087)
raise "expected Ruby fatal capacity guard was not reached"
