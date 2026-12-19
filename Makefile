TARGET := iphone:clang:latest:15.0
INSTALL_TARGET_PROCESSES = MediaStormCamera

ARCHS = arm64 arm64e

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = MediaStormVIP
MediaStormVIP_FILES = Tweak.x
MediaStormVIP_CFLAGS = -fobjc-arc -fblocks
MediaStormVIP_FRAMEWORKS = Foundation UIKit

include $(THEOS_MAKE_PATH)/tweak.mk

after-install::
	install.exec "killall -9 MediaStormCamera 2>/dev/null || true"
