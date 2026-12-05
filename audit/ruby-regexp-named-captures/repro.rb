# CRuby Regexp#named_captures GC-liveness probe.
# The receiver is deliberately temporary.
def build_pattern(iteration)
  names = (1..96).map { |index| "gc_liveness_#{Process.pid}_#{iteration}_#{index}" }
  [names, names.map { |name| "(?<#{name}>.)?" }.join]
end

GC.stress = true
500.times do |iteration|
  names, pattern = build_pattern(iteration)
  captures = Regexp.new(pattern).named_captures
  abort "unexpected capture count: #{captures.length} != #{names.length}" unless captures.length == names.length
end
puts 'RESULT=COMPLETED_WITHOUT_CRASH'
