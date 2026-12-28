// The types and macros of JNI, as much as adhoc_crypto.c names them: a build with no BoringSSL and no JVM ( a microcontroller ) compiles the
// functions for Java all the same and the linker drops what nothing calls. Shared by the backends adhoc_crypto_mbedtls.h and
// adhoc_crypto_monocypher.h.
#ifndef ADHOC_CRYPTO_NOJNI_H
#define ADHOC_CRYPTO_NOJNI_H
#include <stdint.h>

typedef int32_t jint;
typedef int64_t jlong;
typedef uint8_t jboolean;
typedef int8_t jbyte;
typedef int32_t jsize;
typedef void *jobject;
typedef void *jclass;
typedef void *jarray;
typedef void *jbyteArray;
typedef void *jintArray;
typedef void *jstring;
typedef void *jobjectArray;
typedef void *jmethodID;
#define JNI_FALSE 0
#define JNI_TRUE 1
#define JNI_ABORT 2
#define JNIEXPORT
#define JNICALL
struct JNINativeInterface_;
typedef const struct JNINativeInterface_ *JNIEnv;
struct JNINativeInterface_
{
    jboolean (*CallBooleanMethod)(JNIEnv *, jobject, jmethodID, ...);
    void (*DeleteLocalRef)(JNIEnv *, jobject);
    jboolean (*ExceptionCheck)(JNIEnv *);
    void (*ExceptionClear)(JNIEnv *);
    jclass (*FindClass)(JNIEnv *, const char *);
    jsize (*GetArrayLength)(JNIEnv *, jarray);
    jbyte *(*GetByteArrayElements)(JNIEnv *, jbyteArray, jboolean *);
    void (*GetByteArrayRegion)(JNIEnv *, jbyteArray, jsize, jsize, jbyte *);
    void *(*GetDirectBufferAddress)(JNIEnv *, jobject);
    jmethodID (*GetMethodID)(JNIEnv *, jclass, const char *, const char *);
    jclass (*GetObjectClass)(JNIEnv *, jobject);
    void *(*GetPrimitiveArrayCritical)(JNIEnv *, jarray, jboolean *);
    const char *(*GetStringUTFChars)(JNIEnv *, jstring, jboolean *);
    jbyteArray (*NewByteArray)(JNIEnv *, jsize);
    jobject (*NewDirectByteBuffer)(JNIEnv *, void *, jlong);
    jobjectArray (*NewObjectArray)(JNIEnv *, jsize, jclass, jobject);
    jstring (*NewStringUTF)(JNIEnv *, const char *);
    void (*ReleaseByteArrayElements)(JNIEnv *, jbyteArray, jbyte *, jint);
    void (*ReleasePrimitiveArrayCritical)(JNIEnv *, jarray, void *, jint);
    void (*ReleaseStringUTFChars)(JNIEnv *, jstring, const char *);
    void (*SetByteArrayRegion)(JNIEnv *, jbyteArray, jsize, jsize, const jbyte *);
    void (*SetIntArrayRegion)(JNIEnv *, jintArray, jsize, jsize, const jint *);
    void (*SetObjectArrayElement)(JNIEnv *, jobjectArray, jsize, jobject);
};
#endif
