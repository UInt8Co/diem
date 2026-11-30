# Checks encodings written by the code against CDDL schemas.
#
#   ruby Scripts/check-cddl.rb SAMPLES SCHEMA.cddl...
#
# SAMPLES has one sample per line: `valid|invalid RULE LABEL HEX`. The schemas are
# concatenated in order, and each sample must validate against RULE exactly when it is
# marked valid. The Swift test suites write SAMPLES when CDDL_SAMPLES names a file, and
# check that the code's decoders reject every invalid sample.
#
# Requires the reference validator: `gem install cddl -v 0.12.14`.

# Selecting one record as the root leaves the schema's other rules unused; that is expected.
ENV["CDDL_UNUSED_OK"] = "1"
require "cddl"
require "cbor-diagnostic" # for the validator's failure report

samples_path, *schema_paths = ARGV
abort "usage: ruby #{$0} SAMPLES SCHEMA.cddl..." if samples_path.nil? || schema_paths.empty?
schema = schema_paths.map { |path| File.read(path, encoding: "UTF-8") }.join("\n")

parsers = Hash.new do |cache, rule|
  cache[rule] = CDDL::Parser.new("cddl-check-root = #{rule}\n#{schema}")
end

samples = File.readlines(samples_path, chomp: true).reject(&:empty?)
abort "#{samples_path}: no samples" if samples.empty?
failures = 0
samples.each do |line|
  expectation, rule, label, hex = line.split(" ")
  unless %w[valid invalid].include?(expectation) && hex&.match?(/\A(\h\h)+\z/)
    abort "#{samples_path}: malformed line: #{line[0, 120]}"
  end
  instance = CBOR.decode([hex].pack("H*"))
  valid = !!parsers[rule].validate(instance, false)
  next if valid == (expectation == "valid")
  failures += 1
  $stderr.puts "FAIL #{label}: expected #{rule} to #{expectation == "valid" ? "accept" : "reject"} it"
  parsers[rule].validate(instance) if valid == false # prints where validation stopped
end

counts = samples.map { |line| line.split(" ").first }.tally
puts "#{samples.count} samples (#{counts["valid"] || 0} valid, #{counts["invalid"] || 0} invalid), " \
  "#{parsers.size} rules, #{failures} failures"
exit(failures.zero? ? 0 : 1)
