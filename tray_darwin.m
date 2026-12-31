//go:build darwin

#import <Cocoa/Cocoa.h>
#import <dispatch/dispatch.h>

extern void goTrayShow(void);
extern void goTrayHide(void);
extern void goTrayToggleFirewall(void);
extern void goTrayDisconnect(void);
extern void goTrayQuit(void);

@interface BlackCloudTrayHandler : NSObject <NSMenuDelegate>
@property (nonatomic, strong) NSStatusItem *statusItem;
@property (nonatomic, strong) NSMenuItem *statusMenuItem;
@property (nonatomic, strong) NSMenuItem *toggleWindowMenuItem;
@property (nonatomic, strong) NSMenuItem *firewallMenuItem;
@property (nonatomic, strong) NSMenuItem *disconnectMenuItem;
- (void)setup;
- (void)updateConnected:(BOOL)connected;
- (void)updateFirewall:(BOOL)enabled;
- (void)teardown;
- (BOOL)isMainWindowVisible;
- (void)onToggleWindow:(id)sender;
- (void)onToggleFirewall:(id)sender;
- (void)onDisconnect:(id)sender;
- (void)onQuit:(id)sender;
@end

static BlackCloudTrayHandler *gTrayHandler = nil;

static NSImage *blackCloudTrayIcon(BOOL connected) {
    if (@available(macOS 11.0, *)) {
        NSString *symbolName = connected ? @"checkmark.shield.fill" : @"shield";
        NSImage *img = [NSImage imageWithSystemSymbolName:symbolName accessibilityDescription:@"blackCloud"];
        if (img != nil) {
            [img setTemplate:YES];
            return img;
        }
    }
    return nil;
}

@implementation BlackCloudTrayHandler

- (BOOL)isMainWindowVisible {
    for (NSWindow *win in [NSApp windows]) {
        if ([win level] == NSNormalWindowLevel && [win canBecomeKeyWindow] && [win isVisible] && ![win isMiniaturized]) {
            return YES;
        }
    }
    return NO;
}

- (void)setup {
    if (self.statusItem != nil) {
        return;
    }
    self.statusItem = [[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength];
    NSStatusBarButton *btn = self.statusItem.button;
    if (btn != nil) {
        NSImage *icon = blackCloudTrayIcon(NO);
        if (icon != nil) {
            btn.image = icon;
        } else {
            btn.title = @"BC";
        }
        btn.toolTip = @"blackCloud Desktop";
    }

    NSMenu *menu = [[NSMenu alloc] initWithTitle:@"blackCloud"];
    [menu setAutoenablesItems:NO];
    [menu setDelegate:self];

    self.statusMenuItem = [[NSMenuItem alloc] initWithTitle:@"blackCloud · Disconnected" action:nil keyEquivalent:@""];
    [self.statusMenuItem setEnabled:NO];
    [menu addItem:self.statusMenuItem];

    [menu addItem:[NSMenuItem separatorItem]];

    self.toggleWindowMenuItem = [[NSMenuItem alloc] initWithTitle:@"Hide to Tray" action:@selector(onToggleWindow:) keyEquivalent:@""];
    [self.toggleWindowMenuItem setTarget:self];
    [menu addItem:self.toggleWindowMenuItem];

    [menu addItem:[NSMenuItem separatorItem]];

    self.firewallMenuItem = [[NSMenuItem alloc] initWithTitle:@"Firewall (Kill Switch): Off" action:@selector(onToggleFirewall:) keyEquivalent:@""];
    [self.firewallMenuItem setTarget:self];
    [menu addItem:self.firewallMenuItem];

    self.disconnectMenuItem = [[NSMenuItem alloc] initWithTitle:@"Disconnect" action:@selector(onDisconnect:) keyEquivalent:@""];
    [self.disconnectMenuItem setTarget:self];
    [self.disconnectMenuItem setEnabled:NO];
    [menu addItem:self.disconnectMenuItem];

    [menu addItem:[NSMenuItem separatorItem]];

    NSMenuItem *quitItem = [[NSMenuItem alloc] initWithTitle:@"Quit blackCloud" action:@selector(onQuit:) keyEquivalent:@"q"];
    [quitItem setTarget:self];
    [menu addItem:quitItem];

    self.statusItem.menu = menu;
}

- (void)menuWillOpen:(NSMenu *)menu {
    if (self.toggleWindowMenuItem != nil) {
        self.toggleWindowMenuItem.title = [self isMainWindowVisible] ? @"Hide to Tray" : @"Show blackCloud";
    }
}

- (void)updateConnected:(BOOL)connected {
    if (self.statusItem == nil) {
        return;
    }
    NSStatusBarButton *btn = self.statusItem.button;
    if (btn != nil) {
        NSImage *icon = blackCloudTrayIcon(connected);
        if (icon != nil) {
            btn.image = icon;
        }
        btn.toolTip = connected ? @"blackCloud · Protected" : @"blackCloud · Disconnected";
    }
    if (self.statusMenuItem != nil) {
        self.statusMenuItem.title = connected ? @"blackCloud · Protected" : @"blackCloud · Disconnected";
    }
    if (self.disconnectMenuItem != nil) {
        [self.disconnectMenuItem setEnabled:connected];
    }
}

- (void)updateFirewall:(BOOL)enabled {
    if (self.firewallMenuItem != nil) {
        self.firewallMenuItem.title = enabled ? @"Firewall (Kill Switch): On" : @"Firewall (Kill Switch): Off";
        self.firewallMenuItem.state = enabled ? NSControlStateValueOn : NSControlStateValueOff;
    }
}

- (void)teardown {
    if (self.statusItem != nil) {
        [[NSStatusBar systemStatusBar] removeStatusItem:self.statusItem];
        self.statusItem = nil;
    }
}

- (void)onToggleWindow:(id)sender {
    if ([self isMainWindowVisible]) {
        goTrayHide();
    } else {
        [NSApp activateIgnoringOtherApps:YES];
        goTrayShow();
    }
}

- (void)onToggleFirewall:(id)sender {
    goTrayToggleFirewall();
}

- (void)onDisconnect:(id)sender {
    goTrayDisconnect();
}

- (void)onQuit:(id)sender {
    goTrayQuit();
}

@end

void bcTrayStart(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gTrayHandler == nil) {
            gTrayHandler = [[BlackCloudTrayHandler alloc] init];
        }
        [gTrayHandler setup];
    });
}

void bcTrayUpdate(int connected) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gTrayHandler != nil) {
            [gTrayHandler updateConnected:(connected != 0)];
        }
    });
}

void bcTrayUpdateFirewall(int enabled) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gTrayHandler != nil) {
            [gTrayHandler updateFirewall:(enabled != 0)];
        }
    });
}

void bcTrayStop(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gTrayHandler != nil) {
            [gTrayHandler teardown];
            gTrayHandler = nil;
        }
    });
}
