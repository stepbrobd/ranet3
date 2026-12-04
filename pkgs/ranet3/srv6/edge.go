// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package srv6

import "encoding/binary"

// EdgeVerdict is WalkEdge's finding on a packet entering the SR domain from outside it
type EdgeVerdict uint8

const (
	// EdgePass is a chain the walk reads to its end, the header it stopped at being one it does not examine
	EdgePass EdgeVerdict = iota
	// EdgeRoutingHeader is a routing header of a type the edge refuses
	EdgeRoutingHeader
	// EdgeInvalid is a chain longer than maxEdgeHeaders, or cut short inside a header the walk reads
	EdgeInvalid
)

// WalkEdge walks raw, an IPv6 packet entering the SR domain from outside it
// it refuses incomplete Fragment headers and first fragments with incomplete extension chains under RFC 8200 section 4.5
// it refuses routing headers that can steer a packet inside the domain under RFC 8754 section 5.1
// it reports where the walk stopped, leaving later fragments and other unrecognized headers unexamined under RFC 7045 section 2.1
// raw holds at least the fixed header
func WalkEdge(raw []byte) (verdict EdgeVerdict, next byte, offset int) {
	next, offset = raw[6], ipv6HeaderLen
	for steps := 0; ; steps++ {
		switch next {
		case nextHeaderHopByHop, nextHeaderDestOpts, nextHeaderRouting, nextHeaderAuth:
		case nextHeaderFragment:
			following, end, ok := StepExtension(raw, next, offset)
			if !ok || end > len(raw) {
				return EdgeInvalid, next, offset
			}
			if !atomicFragment(raw, offset) {
				if binary.BigEndian.Uint16(raw[offset+2:])&0xfff8 == 0 {
					if steps == maxEdgeHeaders {
						return EdgeInvalid, next, offset
					}
					for read, kind, at := steps+1, following, end; ; read++ {
						step, after, end := stepHeader(raw, kind, at)
						switch step {
						case stepShort, stepLong:
							return EdgeInvalid, kind, at
						case stepUpper, stepFragment:
							return EdgePass, next, offset
						}
						if read == maxEdgeHeaders {
							return EdgeInvalid, kind, at
						}
						kind, at = after, end
					}
				}
				return EdgePass, next, offset
			}
		default:
			return EdgePass, next, offset
		}
		if steps == maxEdgeHeaders {
			return EdgeInvalid, next, offset
		}
		following, end, ok := StepExtension(raw, next, offset)
		if !ok || end > len(raw) {
			return EdgeInvalid, next, offset
		}
		if next == nextHeaderRouting && !forwardedRouting(raw[offset+routingTypeInHeader]) {
			return EdgeRoutingHeader, next, offset
		}
		next, offset = following, end
	}
}

// forwardedRouting reports a routing type the edge forwards, the standardized and undeprecated ones RFC 7045 section 2.1 names
// type 2 of RFC 6275, type 3 of RFC 6554 and the experimental 253 and 254 of RFC 4727
func forwardedRouting(kind byte) bool {
	switch kind {
	case 2, 3, 253, 254:
		return true
	}
	return false
}
