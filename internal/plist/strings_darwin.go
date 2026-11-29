// ABOUTME: Reads typed string arrays and dictionaries from the CoreFoundation dictionary while it is alive.
// ABOUTME: Type errors distinguish a wrong field from a wrong element in a field.

package plist

/*
#include <CoreFoundation/CoreFoundation.h>

static void entries(CFDictionaryRef dictionary, CFTypeRef *keys, CFTypeRef *values) {
	CFDictionaryGetKeysAndValues(dictionary, keys, values);
}
*/
import "C"

import (
	"fmt"
	"unsafe"
)

func stringArray(root C.CFDictionaryRef, key string) ([]string, error) {
	value, err := dictionaryValue(root, key)
	if err != nil || value == 0 {
		return nil, err
	}
	if C.CFGetTypeID(value) != C.CFArrayGetTypeID() {
		return nil, fmt.Errorf("%s holds %s, want CFArray", key, typeName(value))
	}
	array := C.CFArrayRef(value)
	text := make([]string, C.CFArrayGetCount(array))
	for i := range text {
		item := C.CFTypeRef(uintptr(C.CFArrayGetValueAtIndex(array, C.CFIndex(i))))
		if text[i], err = stringElement(item); err != nil {
			return nil, fmt.Errorf("%s[%d] %w", key, i, err)
		}
	}
	return text, nil
}

func stringDictionary(root C.CFDictionaryRef, key string) (map[string]string, error) {
	value, err := dictionaryValue(root, key)
	if err != nil || value == 0 {
		return nil, err
	}
	if C.CFGetTypeID(value) != C.CFDictionaryGetTypeID() {
		return nil, fmt.Errorf("%s holds %s, want CFDictionary", key, typeName(value))
	}
	dict := C.CFDictionaryRef(value)
	count := C.CFDictionaryGetCount(dict)
	text := make(map[string]string, count)
	if count == 0 {
		return text, nil
	}
	keys, values := make([]C.CFTypeRef, count), make([]C.CFTypeRef, count)
	C.entries(dict, unsafe.SliceData(keys), unsafe.SliceData(values))
	for i, item := range values {
		name, err := stringElement(keys[i])
		if err != nil {
			return nil, fmt.Errorf("%s dictionary key %w", key, err)
		}
		if text[name], err = stringElement(item); err != nil {
			return nil, fmt.Errorf("%s[%q] %w", key, name, err)
		}
	}
	return text, nil
}

func stringElement(value C.CFTypeRef) (string, error) {
	if C.CFGetTypeID(value) != C.CFStringGetTypeID() {
		return "", fmt.Errorf("holds %s, want CFString", typeName(value))
	}
	return goString(C.CFStringRef(value))
}
