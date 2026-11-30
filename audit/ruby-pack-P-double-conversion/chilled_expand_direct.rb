# Intentionally no frozen_string_literal comment: this must be a chilled literal.

UTF32 = Encoding.find("UTF-32BE")
raise "UTF-32BE must have four-byte minimum characters" unless UTF32.max_char_size == 4
Warning[:deprecated] = true
$VERBOSE = false

$buffer = eval('$buffer = ""')
$mutate_buffer = true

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

require_relative "expand_outbuf"

puts "before_length=#{$buffer.bytesize}"
puts "before_encoding=#{$buffer.encoding}"
expand_and_fill($buffer, 4087)
puts "after_length=#{$buffer.bytesize}"
puts "after_encoding=#{$buffer.encoding}"
raise "Warning.warn callback was not invoked" if $mutate_buffer
raise "output buffer encoding was not changed" unless $buffer.encoding == UTF32
puts "RESULT=CORE_EXPAND_AND_SET_LEN_RETURNED"
