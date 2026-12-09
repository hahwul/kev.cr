# Demonstrates JSON round-tripping — useful when persisting filtered
# subsets to disk or POST'ing them to downstream services.
require "json"
require "../src/kev"

catalog = KEV.parse(File.read("spec/fixtures/sample_catalog.json"))

log4j = catalog["CVE-2021-44228"]
puts JSON.parse(log4j.to_json).to_pretty_json

reparsed = KEV::Catalog.parse(catalog.to_json)
puts
puts "Round-trip: #{catalog.size} == #{reparsed.size}"
