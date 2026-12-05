# CRuby Integer(obj) -> to_str temporary String GC-liveness probe.
# The returned String is intentionally not retained by the source object.

class EphemeralIntegerSource
  def initialize(digits)
    @digits = digits
  end

  def to_str
    @digits.dup
  end
end

lengths = [100, 700, 10_000, 50_000]
lengths.each do |length|
  digits = '9' * length
  expected = digits.to_i

  # Control: the receiver String remains on the Ruby VM argument stack.
  GC.stress = true
  3.times do
    actual = Integer(digits)
    abort "String control mismatch at #{length}" unless actual == expected
  end

  # Candidate: rb_check_string_type(val) obtains a fresh String via #to_str;
  # object.c then passes it into rb_str_convert_to_inum().
  20.times do |iteration|
    actual = Integer(EphemeralIntegerSource.new(digits))
    abort "to_str conversion mismatch at #{length}/#{iteration}" unless actual == expected
  end

  GC.stress = false
  puts "RESULT=OK digits=#{length} custom_to_str=20 direct_string=3"
end
GC.stress = false
puts 'RESULT=COMPLETED_WITHOUT_CRASH'
