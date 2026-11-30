# Intentionally no frozen_string_literal comment: this must be a chilled literal.
Warning[:deprecated] = true
$VERBOSE = false

$buffer = eval('$buffer = ""')
$mutate_buffer = true

module ChilledBufferMutation
  def warn(message, category: nil, **kwargs)
    if $mutate_buffer && category == :deprecated
      $mutate_buffer = false
      $buffer.force_encoding(Encoding.find("UTF-32BE"))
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
puts "RESULT=CORE_EXPAND_AND_SET_LEN_RETURNED"
