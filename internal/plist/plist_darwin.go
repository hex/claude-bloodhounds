// ABOUTME: Reads property-list dictionaries through CoreFoundation's CFPropertyListCreateWithData, through cgo.
// ABOUTME: It reads XML and binary property lists only, as Python's plistlib does; an OpenStep one is unreadable.

//go:build darwin

package plist

/*
#cgo LDFLAGS: -framework CoreFoundation
#include <CoreFoundation/CoreFoundation.h>

static CFTypeRef valueForKey(CFDictionaryRef dictionary, CFStringRef key) {
	return CFDictionaryGetValue(dictionary, key);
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
	"os"
	"unsafe"

	"claude-bloodhounds/internal/pytruth"
)

// withDictionary lends the root to read while CoreFoundation still owns it. Bytes that are not an XML or binary
// property list by plistlib's test of their start, that CoreFoundation cannot read or reads in another format, and a
// list whose root is not a dictionary are errors.
func withDictionary(data []byte, read func(C.CFDictionaryRef) error) error {
	wanted, err := plistFormat(data)
	if err != nil {
		return err
	}
	var bytes *C.UInt8
	if len(data) > 0 {
		bytes = (*C.UInt8)(unsafe.Pointer(&data[0]))
	}
	cfData := C.CFDataCreate(C.kCFAllocatorDefault, bytes, C.CFIndex(len(data)))
	if cfData == 0 {
		return errors.New("CoreFoundation could not copy the property list")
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
		return fmt.Errorf("CoreFoundation cannot read it: %s", why)
	}
	defer C.CFRelease(root)
	if format != wanted {
		return fmt.Errorf("it starts as %s but CoreFoundation read it as %s", formatName(wanted), formatName(format))
	}
	if C.CFGetTypeID(root) != C.CFDictionaryGetTypeID() {
		return fmt.Errorf("it holds a %s, not a dictionary", typeName(root))
	}
	return read(C.CFDictionaryRef(root))
}

// dictionaryValue finds key without treating a NUL in its UTF-8 bytes as the end of the name.
func dictionaryValue(dict C.CFDictionaryRef, key string) (C.CFTypeRef, error) {
	utf8 := (*C.UInt8)(unsafe.Pointer(unsafe.StringData(key)))
	name := C.CFStringCreateWithBytes(C.kCFAllocatorDefault, utf8, C.CFIndex(len(key)), C.kCFStringEncodingUTF8, 0)
	if name == 0 {
		return 0, fmt.Errorf("%q is not a UTF-8 property list key", key)
	}
	defer C.CFRelease(C.CFTypeRef(name))
	return C.valueForKey(dict, name), nil
}

// Read returns the named string array and string dictionary in a plist file. An absent key gives nil,
// while a present empty array or dictionary is returned as an empty slice or map.
func Read(path, arrayKey, dictionaryKey string) ([]string, map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read property list: %w", err)
	}
	args, env, err := StringFields(data, arrayKey, dictionaryKey)
	if err != nil {
		return nil, nil, fmt.Errorf("property list %q: %w", path, err)
	}
	return args, env, nil
}

// StringFields reads the named fields of one snapshot of a property-list dictionary.
func StringFields(data []byte, arrayKey, dictionaryKey string) ([]string, map[string]string, error) {
	var args []string
	var env map[string]string
	if err := withDictionary(data, func(root C.CFDictionaryRef) error {
		var err error
		args, err = stringArray(root, arrayKey)
		if err != nil {
			return err
		}
		env, err = stringDictionary(root, dictionaryKey)
		return err
	}); err != nil {
		return nil, nil, err
	}
	return args, env, nil
}

// Values reads the fixed keys an Info.plist caller needs using plistlib's scalar and container types.
func Values(data []byte, keys ...string) (map[string]any, error) {
	values := make(map[string]any, len(keys))
	if err := withDictionary(data, func(root C.CFDictionaryRef) error {
		for _, key := range keys {
			value, err := dictionaryValue(root, key)
			if err != nil {
				return err
			}
			if values[key], err = readValue(value); err != nil {
				return fmt.Errorf("%s %w", key, err)
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return values, nil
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

// readValue reads one value of the dictionary as plistlib gives it, for the apps collector; a null pointer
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
