//go:build android && cgo

package main

/*
#include <jni.h>
#include <stdlib.h>

static jint jniGetArrayLength(void *envPtr, void *array) {
	JNIEnv *env = (JNIEnv *)envPtr;
	return (*env)->GetArrayLength(env, (jarray)array);
}

static void *jniGetByteArrayData(void *envPtr, void *array, jint length) {
	JNIEnv *env = (JNIEnv *)envPtr;
	jbyte *data = (jbyte *)malloc((size_t)(length > 0 ? length : 1));
	if (data == NULL) {
		return NULL;
	}
	if (length > 0) {
		(*env)->GetByteArrayRegion(env, (jbyteArray)array, 0, length, data);
	}
	return data;
}

static void *jniNewByteArray(void *envPtr, jint length) {
	JNIEnv *env = (JNIEnv *)envPtr;
	return (void *)(*env)->NewByteArray(env, length);
}

static void jniSetByteArrayRegion(void *envPtr, void *array, jint length, const void *data) {
	JNIEnv *env = (JNIEnv *)envPtr;
	if (length > 0) {
		(*env)->SetByteArrayRegion(env, (jbyteArray)array, 0, length, (const jbyte *)data);
	}
}

static void jniThrowNew(void *envPtr, const char *className, const char *message) {
	JNIEnv *env = (JNIEnv *)envPtr;
	jclass clazz = (*env)->FindClass(env, className);
	if (clazz != NULL) {
		(*env)->ThrowNew(env, clazz, message);
		(*env)->DeleteLocalRef(env, clazz);
	}
}
*/
import "C"

import (
	"errors"
	"unsafe"
)

func throwJNI(env unsafe.Pointer, className, message string) {
	cClass := C.CString(className)
	cMessage := C.CString(message)
	defer C.free(unsafe.Pointer(cClass))
	defer C.free(unsafe.Pointer(cMessage))
	C.jniThrowNew(env, cClass, cMessage)
}

func readJavaByteArray(env, array unsafe.Pointer) ([]byte, error) {
	length := int(C.jniGetArrayLength(env, array))
	if length < 0 {
		return nil, errors.New("negative array length")
	}
	if length == 0 {
		return []byte{}, nil
	}
	data := C.jniGetByteArrayData(env, array, C.jint(length))
	if data == nil {
		return nil, errors.New("out of memory")
	}
	defer C.free(data)
	return C.GoBytes(data, C.int(length)), nil
}

func newJavaByteArray(env unsafe.Pointer, data []byte) unsafe.Pointer {
	array := C.jniNewByteArray(env, C.jint(len(data)))
	if array == nil {
		return nil
	}
	if len(data) > 0 {
		C.jniSetByteArrayRegion(env, array, C.jint(len(data)), unsafe.Pointer(&data[0]))
	}
	return array
}

//export Java_org_microg_gms_potokens_RemoteService_nativeMintPoToken
func Java_org_microg_gms_potokens_RemoteService_nativeMintPoToken(env unsafe.Pointer, thiz unsafe.Pointer, inputData unsafe.Pointer) unsafe.Pointer {
	if inputData == nil {
		throwJNI(env, "java/lang/NullPointerException", "identifier")
		return nil
	}
	data, err := readJavaByteArray(env, inputData)
	if err != nil {
		throwJNI(env, "java/lang/IllegalStateException", "Native token minting failed")
		return nil
	}
	token, err := MintPoToken(data)
	if err != nil {
		if errors.Is(err, ErrNullIdentifier) {
			throwJNI(env, "java/lang/NullPointerException", "identifier")
			return nil
		}
		throwJNI(env, "java/lang/IllegalStateException", "Native token randomness unavailable")
		return nil
	}
	return newJavaByteArray(env, token)
}

//export Java_org_microg_gms_potokens_RemoteService_nativeCompleteRequest
func Java_org_microg_gms_potokens_RemoteService_nativeCompleteRequest(env unsafe.Pointer, thiz unsafe.Pointer, bodyArray unsafe.Pointer, identifierArray unsafe.Pointer, day int32) unsafe.Pointer {
	if bodyArray == nil {
		throwJNI(env, "java/lang/NullPointerException", "body")
		return nil
	}
	if identifierArray == nil {
		throwJNI(env, "java/lang/NullPointerException", "identifier")
		return nil
	}
	body, err := readJavaByteArray(env, bodyArray)
	if err != nil {
		throwJNI(env, "java/lang/IllegalStateException", "Native request unavailable")
		return nil
	}
	identifier, err := readJavaByteArray(env, identifierArray)
	if err != nil {
		throwJNI(env, "java/lang/IllegalStateException", "Native request unavailable")
		return nil
	}
	result, err := CompleteRequest(body, identifier, day)
	if err != nil {
		if errors.Is(err, ErrBadBody) {
			throwJNI(env, "java/lang/IllegalArgumentException", "body")
			return nil
		}
		if errors.Is(err, ErrNullBody) {
			throwJNI(env, "java/lang/NullPointerException", "body")
			return nil
		}
		if errors.Is(err, ErrNullIdentifier) {
			throwJNI(env, "java/lang/NullPointerException", "identifier")
			return nil
		}
		throwJNI(env, "java/lang/IllegalStateException", "Native request unavailable")
		return nil
	}
	return newJavaByteArray(env, result)
}
