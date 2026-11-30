# Intentionally no frozen_string_literal comment: this must be a chilled literal.
require_relative "expand_outbuf"

UTF32 = Encoding.find("UTF-32BE")
raise "UTF-32BE encoding not loaded" unless UTF32.name == "UTF-32BE"

Warning[:deprecated] = true
$VERBOSE = false
$mutate_buffer = true
$stderr.sync = true

module ChilledBufferMutation
  def warn(message, category: nil, **kwargs)
    $stderr.puts("WARN_HOOK_ENTER category=#{category.inspect} mutate=#{$mutate_buffer.inspect}")
    if $mutate_buffer && category == :deprecated
      $mutate_buffer = false
      $buffer.force_encoding(UTF32)
      $stderr.puts("WARN_HOOK_CHANGED_ENCODING=#{$buffer.encoding}")
      return nil
    end
    super
  end
end
Warning.singleton_class.prepend(ChilledBufferMutation)

control = String.new
expand_and_fill(control, 4087)
raise "mutable control failed" unless control.bytesize == 4087
$stderr.puts("CONTROL_MUTABLE_STRING=PASS")

$buffer = eval('$buffer = ""')
$stderr.puts("BEFORE_ENCODING=#{$buffer.encoding} bytesize=#{$buffer.bytesize}")
$stderr.puts("CALLING_EXPAND_AND_FILL size=4087")
expand_and_fill($buffer, 4087)
$stderr.puts("AFTER_ENCODING=#{$buffer.encoding} bytesize=#{$buffer.bytesize}")
raise "Warning.warn callback was not invoked" if $mutate_buffer
raise "output buffer encoding was not changed" unless $buffer.encoding == UTF32
puts "RESULT=CORE_EXPAND_AND_SET_LEN_RETURNED"
