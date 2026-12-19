// Types for the copied dostal-tools motion kit (motion-kit.js): only what the app imports.
export function themeWipe(apply: () => void, options?: { from?: Event | { x: number; y: number }; duration?: number; easing?: string }): Promise<void> | void;
export function reducedMotion(): boolean;
