#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <string.h>

static int fail(const char *message, OSStatus status) {
    fprintf(stderr, "keychain-reader: %s (OSStatus %d)\n", message, (int)status);
    return 1;
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc != 4) {
            return fail("usage: keychain-reader SERVICE ACCOUNT KEYCHAIN_PATH", errSecParam);
        }

        NSString *service = [NSString stringWithUTF8String:argv[1]];
        NSString *account = [NSString stringWithUTF8String:argv[2]];
        NSString *path = [NSString stringWithUTF8String:argv[3]];
        SecKeychainRef keychain = NULL;
        OSStatus status = SecKeychainOpen(path.fileSystemRepresentation, &keychain);
        if (status != errSecSuccess || keychain == NULL) {
            return fail("could not open configured file-based keychain", status);
        }

        NSDictionary *query = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: service,
            (__bridge id)kSecAttrAccount: account,
            (__bridge id)kSecReturnData: @YES,
            (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne,
            (__bridge id)kSecMatchSearchList: @[(__bridge id)keychain],
        };
        CFTypeRef result = NULL;
        status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
        if (status == errSecItemNotFound || status == errSecInteractionNotAllowed) {
            // System Keychain is file-based. Fall back to SecKeychain's direct
            // lookup if the SecItem shim cannot find/read the item in this
            // daemon context.
            UInt32 passwordLength = 0;
            void *passwordData = NULL;
            status = SecKeychainFindGenericPassword(
                keychain,
                (UInt32)strlen(argv[1]), argv[1],
                (UInt32)strlen(argv[2]), argv[2],
                &passwordLength, &passwordData, NULL);
            if (status == errSecSuccess && passwordData != NULL) {
                NSData *data = [NSData dataWithBytes:passwordData length:passwordLength];
                [[NSFileHandle fileHandleWithStandardOutput] writeData:data];
                SecKeychainItemFreeContent(NULL, passwordData);
                CFRelease(keychain);
                return 0;
            }
        }
        if (status != errSecSuccess || result == NULL) {
            if (result != NULL) CFRelease(result);
            CFRelease(keychain);
            return fail("could not read configured generic-password item", status);
        }

        NSData *data = CFBridgingRelease(result);
        [[NSFileHandle fileHandleWithStandardOutput] writeData:data];
        CFRelease(keychain);
        return 0;
    }
}
