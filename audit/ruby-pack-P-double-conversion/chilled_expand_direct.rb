# Intentionally no frozen_string_literal comment: this must be a chilled literal.

UTF32 = Encoding.find("UTF-32BE")
raise "UTF-32BE must have four-byte minimum characters" unless UTF32.name == "UTF-32BE"
Warning[:deprecated] = true
$VERBOSE = false

# Safe control: the warning callback does not change the encoding.
$buffer = eval('$buffer = ""')
$mutate_buffer = false
expand_and_fill($buffer, 4087)
raise "control unexpectedly changed encoding" unless $buffer.encoding == Encoding::UTF_8
puts "CONTROL_NO_ENCODING_CHANGE=PASS"

# Trigger: a second chilled literal is changed to UTF-32BE from Warning.warn.
$buffer = eval('$buffer = ""')
$mutate_buffer = true

puts "before_length=#{$buffer.bytesize}"
puts "before_encoding=#{$buffer.encoding}"
expand_and_fill($buffer, 4087)
puts "after_length=#{$buffer.bytesize}"
puts "after_encoding=#{$buffer.encoding}"
raise "Warning.warn callback was not invoked" if $mutate_buffer
raise "output buffer encoding was not changed" unless $buffer.encoding == UTF32
puts "RESULT=CORE_EXPAND_AND_SET_LEN_RETURNED"
