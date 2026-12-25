package s7commplus

import "fmt"

// Limits bound the multi-item requests: at most MaxItems items per request and request
// frames of at most MaxRequestBytes bytes; 0 turns a limit off. The defaults are those
// of s7commplus (50 and 900).
type Limits struct {
	MaxItems        int
	MaxRequestBytes int
}

// DefaultLimits are s7commplus's defaults.
var DefaultLimits = Limits{MaxItems: 50, MaxRequestBytes: 900}

// DefaultMaxParallel is how many read requests are on their way at once. An S7-1500 was
// fastest with 8, an S7-1200 with 4 or more.
const DefaultMaxParallel = 8

// planRequests splits n items, in order, into requests and builds each payload, as
// s7commplus _request_chunks does. Every payload is built before anything is sent, so an
// item too large for a request on its own fails before the first request.
func planRequests(n int, limits Limits, overhead int, build func(start, end int) []byte) ([][2]int, [][]byte, error) {
	if n == 0 {
		return nil, nil, nil
	}
	var ranges [][2]int
	var payloads [][]byte
	if limits.MaxRequestBytes <= 0 {
		size := limits.MaxItems
		if size <= 0 {
			size = n
		}
		for start := 0; start < n; start += size {
			end := min(start+size, n)
			ranges = append(ranges, [2]int{start, end})
			payloads = append(payloads, build(start, end))
		}
		return ranges, payloads, nil
	}
	budget := limits.MaxRequestBytes - overhead
	single := make([]int, n)
	for i := range single {
		single[i] = len(build(i, i+1))
	}
	fixed := 0
	if n > 1 {
		fixed = single[0] + single[1] - len(build(0, 2))
	}
	limit := limits.MaxItems
	if limit <= 0 {
		limit = n
	}
	for start := 0; start < n; {
		end := start + 1
		estimate := single[start]
		for end < n && end-start < limit && estimate+single[end]-fixed <= budget {
			estimate += single[end] - fixed
			end++
		}
		payload := build(start, end)
		for len(payload) > budget && end-start > 1 {
			end--
			payload = build(start, end)
		}
		if len(payload) > budget {
			return nil, nil, fmt.Errorf("s7commplus: item %d alone needs a %d-byte request, over max_request_bytes=%d; split the value or raise the limit",
				start+1, len(payload)+overhead, limits.MaxRequestBytes)
		}
		ranges = append(ranges, [2]int{start, end})
		payloads = append(payloads, payload)
		start = end
	}
	return ranges, payloads, nil
}
