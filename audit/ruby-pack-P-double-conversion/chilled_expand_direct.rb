# Intentionally no frozen_string_literal comment: this must be a chilled literal.
require_relative "expand_outbuf"

UTF32 = Encoding.find("UTF-32BE")
raise "UTF-32BE encoding not loaded" unless UTF32.name == "UTF-32BE"

Warning[:deprecated] = true
$VERBOSE = false
$mutate_buffer = false

module ChilledBufferMutation
  def warn(message, category: nil, **kwargs)
    if $mutate_buffer && category == :deprecated
      $mutate_buffer = false
      $buffer.force_encoding(UTF32)
      return nil
    end
    super
  end
end
Warning.singleton_class.prepend(ChilledBufferMutation)

# Safe control: without reentrant encoding mutation, the operation must be clean.
$buffer = eval('$buffer = ""')
expand_and_fill($buffer, 4088)
raise "control unexpectedly changed encoding" unless $buffer.encoding == Encoding::UTF_8
puts "CONTROL_NO_ENCODING_CHANGE=PASS"

# Trigger: Warning.warn changes the same chilled output buffer to UTF-32BE
# after rb_str_modify_expand cached the original one-byte terminator width.
$buffer = eval('$buffer = ""')
$mutate_buffer = true
puts "before_length=#{$buffer.bytesize}"
puts "before_encoding=#{$buffer.encoding}"
expand_and_fill($buffer, 4088)
puts "after_length=#{$buffer.bytesize}"
puts "after_encoding=#{$buffer.encoding}"
raise "Warning.warn callback was not invoked" if $mutate_buffer
raise "output buffer encoding was not changed" unless $buffer.encoding == UTF32
puts "RESULT=CORE_EXPAND_AND_SET_LEN_RETURNED"
