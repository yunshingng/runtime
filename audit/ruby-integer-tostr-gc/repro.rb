# CRuby public API GC-liveness probes for temporary #to_str Strings.
# CI trigger refresh 2026-12-05.
# The conversion object keeps only its source text; each #to_str call returns
# a fresh String which is not retained by the caller.

require 'date'

class EphemeralText
  def initialize(text)
    @text = text
  end
  def to_str
    @text.dup
  end
end

def check_date_strptime
  source = '2026-12-05'
  format = '%Y-%m-%d'
  expected = Date._strptime(source, format)

  # vfmt is obtained from #to_str; Date._strptime stores its RSTRING_PTR,
  # allocates the result Hash, and then parses using the raw format pointer.
  100.times do |i|
    actual = Date._strptime(source, EphemeralText.new(format))
    abort "Date._strptime temporary format mismatch at #{i}: #{actual.inspect}" unless actual == expected
  end

  # On current master, vstr is also no longer referenced after its pointer
  # is extracted; older release branches retain it after parsing for encoding.
  100.times do |i|
    actual = Date._strptime(EphemeralText.new(source), format)
    abort "Date._strptime temporary source mismatch at #{i}: #{actual.inspect}" unless actual == expected
  end

  # Exercise both converted arguments at once.
  100.times do |i|
    actual = Date._strptime(EphemeralText.new(source), EphemeralText.new(format))
    abort "Date._strptime two temporaries mismatch at #{i}: #{actual.inspect}" unless actual == expected
  end
  puts 'RESULT=DATE_STRPTIME_TO_STR_COMPLETED'
end

def check_integer_to_str
  [32, 100, 700, 10_000].each do |length|
    digits = '9' * length
    expected = digits.to_i
    20.times do |i|
      actual = Integer(EphemeralText.new(digits))
      abort "Integer(to_str) mismatch length=#{length} iteration=#{i}" unless actual == expected
    end
  end
  puts 'RESULT=INTEGER_TO_STR_COMPLETED'
end

GC.stress = true
begin
  check_date_strptime
  check_integer_to_str
ensure
  GC.stress = false
end
puts 'RESULT=COMPLETED_WITHOUT_CRASH'
