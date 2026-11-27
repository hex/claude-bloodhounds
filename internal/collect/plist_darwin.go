// ABOUTME: Reads an app's Info.plist through CoreFoundation's CFPropertyListCreateWithData, through cgo.
// ABOUTME: It reads XML and binary property lists only, as Python's plistlib does; an OpenStep one is unreadable.

//go:build darwin

package collect

/*
#cgo LDFLAGS: -framework CoreFoundation
#include <CoreFoundation/CoreFoundation.h>
#include <stdlib.h>

static CFTypeRef dictionaryValue(CFDictionaryRef dictionary, const char *key) {
	CFStringRef name = CFStringCreateWithCString(NULL, key, kCFStringEncodingUTF8);
	CFTypeRef value = CFDictionaryGetValue(dictionary, name);
	CFRelease(name);
	return value;
}

static CFStringRef numberText(CFNumberRef number) {
	return CFStringCreateWithFormat(NULL, NULL, CFSTR("%@"), number);
}
*/
import "C"

import (
	"errors"
	"fmt"
	"math/big"
	"unsafe"

	"claude-bloodhounds/internal/pytruth"
)

// parseInfoPlist reads the keys the apps collector needs from an Info.plist's bytes. Bytes that are not an XML or binary
// property list by plistlib's test of their start, that CoreFoundation cannot read or reads in another format, and a
// list whose root is not a dictionary are errors.
func parseInfoPlist(data []byte) (bundleInfo, error) {
	wanted, err := plistFormat(data)
	if err != nil {
		return bundleInfo{}, err
	}
	var bytes *C.UInt8
	if len(data) > 0 {
		bytes = (*C.UInt8)(unsafe.Pointer(&data[0]))
	}
	cfData := C.CFDataCreate(C.kCFAllocatorDefault, bytes, C.CFIndex(len(data)))
	if cfData == 0 {
		return bundleInfo{}, errors.New("CoreFoundation could not copy the property list")
	}
	defer C.CFRelease(C.CFTypeRef(cfData))
	var format C.CFPropertyListFormat
	var cfErr C.CFErrorRef
	root := C.CFPropertyListCreateWithData(C.kCFAllocatorDefault, cfData, C.kCFPropertyListImmutable, &format, &cfErr)
	if root == 0 {
		why := "no reason given"
		if cfErr != 0 {
			description := C.CFErrorCopyDescription(cfErr)
			text, err := goString(C.CFStringRef(description))
			if err != nil {
				text = fmt.Sprintf("a reason whose text %v", err)
			}
			why = text
			C.CFRelease(C.CFTypeRef(description))
			C.CFRelease(C.CFTypeRef(cfErr))
		}
		return bundleInfo{}, fmt.Errorf("CoreFoundation cannot read it: %s", why)
	}
	defer C.CFRelease(root)
	if format != wanted {
		return bundleInfo{}, fmt.Errorf("it starts as %s but CoreFoundation read it as %s", formatName(wanted), formatName(format))
	}
	if C.CFGetTypeID(root) != C.CFDictionaryGetTypeID() {
		return bundleInfo{}, fmt.Errorf("it holds a %s, not a dictionary", typeName(root))
	}
	dictionary := C.CFDictionaryRef(root)
	var info bundleInfo
	for _, field := range []struct {
		key   string
		value *any
	}{
		{"CFBundleIdentifier", &info.bundleID},
		{"CFBundleShortVersionString", &info.shortVersion},
		{"CFBundleVersion", &info.version},
	} {
		key := C.CString(field.key)
		value := C.dictionaryValue(dictionary, key)
		C.free(unsafe.Pointer(key))
		if *field.value, err = readValue(value); err != nil {
			return bundleInfo{}, fmt.Errorf("%s %w", field.key, err)
		}
	}
	return info, nil
}

// plistFormat is the format plistlib picks from the first bytes: XML when they start with <?xml or <plist, alone or
// after a UTF-8 or UTF-16 byte order mark in that encoding, binary when they start with bplist00. Anything else, an
// empty file and an OpenStep property list among them, is an error.
func plistFormat(data []byte) (C.CFPropertyListFormat, error) {
	for _, prefix := range []string{"<?xml", "<plist"} {
		utf16BE, utf16LE := []byte{0xfe, 0xff}, []byte{0xff, 0xfe}
		for i := range len(prefix) {
			utf16BE = append(utf16BE, 0, prefix[i])
			utf16LE = append(utf16LE, prefix[i], 0)
		}
		for _, start := range [][]byte{[]byte(prefix), append([]byte{0xef, 0xbb, 0xbf}, prefix...), utf16BE, utf16LE} {
			if len(data) >= len(start) && string(data[:len(start)]) == string(start) {
				return C.kCFPropertyListXMLFormat_v1_0, nil
			}
		}
	}
	if len(data) >= 8 && string(data[:8]) == "bplist00" {
		return C.kCFPropertyListBinaryFormat_v1_0, nil
	}
	return 0, errors.New("it is neither an XML nor a binary property list")
}

// formatName names one of the three formats CoreFoundation reads.
func formatName(format C.CFPropertyListFormat) string {
	switch format {
	case C.kCFPropertyListXMLFormat_v1_0:
		return "an XML property list"
	case C.kCFPropertyListBinaryFormat_v1_0:
		return "a binary property list"
	case C.kCFPropertyListOpenStepFormat:
		return "an OpenStep property list"
	}
	panic(fmt.Sprintf("CoreFoundation returned the unknown property list format %d", format))
}

// readValue reads one value of the dictionary as plistlib gives it, in the Go types bundleInfo names; a null pointer
// and a null value read as missing, which is nil.
func readValue(value C.CFTypeRef) (any, error) {
	if value == 0 {
		return nil, nil
	}
	switch kind := C.CFGetTypeID(value); kind {
	case C.CFNullGetTypeID():
		return nil, nil
	case C.CFStringGetTypeID():
		return goString(C.CFStringRef(value))
	case C.CFBooleanGetTypeID():
		return C.CFBooleanGetValue(C.CFBooleanRef(value)) != 0, nil
	case C.CFNumberGetTypeID():
		number := C.CFNumberRef(value)
		if C.CFNumberIsFloatType(number) != 0 {
			var real C.double
			if C.CFNumberGetValue(number, C.kCFNumberDoubleType, unsafe.Pointer(&real)) == 0 {
				return nil, errors.New("holds a real number that is not a double")
			}
			return float64(real), nil
		}
		// CoreFoundation holds an integer from 2^63 to 2^64-1 in 128 bits, which it converts to a negative SInt64 and
		// calls that exact, so the integer is read from its decimal text.
		description := C.numberText(number)
		defer C.CFRelease(C.CFTypeRef(description))
		text, err := goString(description)
		if err != nil {
			return nil, fmt.Errorf("holds an integer whose text %w", err)
		}
		integer, ok := new(big.Int).SetString(text, 10)
		if !ok {
			return nil, fmt.Errorf("holds an integer whose text %q is not decimal digits", text)
		}
		return integer, nil
	case C.CFDataGetTypeID():
		return pytruth.Container{Type: "data", Length: int(C.CFDataGetLength(C.CFDataRef(value)))}, nil
	case C.CFArrayGetTypeID():
		return pytruth.Container{Type: "array", Length: int(C.CFArrayGetCount(C.CFArrayRef(value)))}, nil
	case C.CFDictionaryGetTypeID():
		return pytruth.Container{Type: "dictionary", Length: int(C.CFDictionaryGetCount(C.CFDictionaryRef(value)))}, nil
	default:
		return pytruth.Object{Type: typeName(value)}, nil
	}
}

// goString is the whole text of a CoreFoundation string in UTF-8, NUL characters included. A string that does not
// convert whole, such as one holding a lone surrogate, is an error.
func goString(text C.CFStringRef) (string, error) {
	whole := C.CFRangeMake(0, C.CFStringGetLength(text))
	var size C.CFIndex
	if converted := C.CFStringGetBytes(text, whole, C.kCFStringEncodingUTF8, 0, 0, nil, 0, &size); converted != whole.length {
		return "", fmt.Errorf("holds a string of which only %d of %d UTF-16 units convert to UTF-8", converted, whole.length)
	}
	buffer := make([]byte, size+1)
	C.CFStringGetBytes(text, whole, C.kCFStringEncodingUTF8, 0, 0, (*C.UInt8)(unsafe.Pointer(&buffer[0])), size, &size)
	return string(buffer[:size]), nil
}

// typeName is CoreFoundation's name for the type of value, such as CFArray.
func typeName(value C.CFTypeRef) string {
	description := C.CFCopyTypeIDDescription(C.CFGetTypeID(value))
	defer C.CFRelease(C.CFTypeRef(description))
	name, err := goString(description)
	if err != nil {
		return "type CoreFoundation cannot name"
	}
	return name
}
