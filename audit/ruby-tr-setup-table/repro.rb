# Probe the tr_setup_table selector lifetime in String#count/delete/squeeze.
# The selector is an object; #to_str returns a fresh String that is not
# retained by the selector object or by the Ruby VM argument stack.

UNICODE_SELECTOR = (0x100..0x1ff).map { |codepoint| codepoint.chr(Encoding::UTF_8) }.join.freeze

class EphemeralSelector
  def to_str
    UNICODE_SELECTOR.dup
  end
end

api = ARGV.fetch(0)
source = "\u0100" * 128
selector = EphemeralSelector.new

GC.stress = true
10.times do |iteration|
  case api
  when 'count'
    result = source.count(selector)
    abort "wrong count at #{iteration}: #{result}" unless result == 128
  when 'delete'
    result = source.delete(selector)
    abort "wrong delete at #{iteration}: #{result.bytesize}" unless result.empty?
  when 'squeeze'
    result = source.squeeze(selector)
    abort "wrong squeeze at #{iteration}: #{result.bytesize}" unless result == "\u0100"
  else
    abort "unknown API: #{api}"
  end
end
GC.stress = false
puts "RESULT=COMPLETED api=#{api}"
