// How --wakes reads a wait inside win32u: rest (the thread's own message wait) or a window call,
// named by its outermost user32 function; and what it waited for, from the kernel's reason.
public class WakesTests
{
    [Theory]
    [InlineData("NtUserGetMessage", "GetMessageW", "NtUserGetMessage")]
    [InlineData("NtUserPeekMessage", "PeekMessageW", "NtUserPeekMessage")]
    [InlineData("ZwUserMsgWaitForMultipleObjectsEx", null, "NtUserMsgWaitForMultipleObjectsEx")]  // the stub's other name
    [InlineData("ZwUserWaitMessage", "WaitMessage", "NtUserWaitMessage")]
    public void A_threads_own_message_wait_is_rest(string syscall, string? api, string stub)
    {
        Assert.Equal((stub, true), Wakes.Classify(syscall, api));
    }

    [Theory]
    [InlineData("NtUserMessageCall", "SendMessageW", "user32!SendMessageW")]
    [InlineData("ZwUserMessageCall", "SendMessageTimeoutW", "user32!SendMessageTimeoutW")]
    [InlineData("NtUserSetWindowPos", null, "win32u!NtUserSetWindowPos")]
    [InlineData("ZwGdiCreateCompatibleBitmap", null, "win32u!NtGdiCreateCompatibleBitmap")]
    public void Any_other_wait_in_win32u_is_a_window_call(string syscall, string? api, string call)
    {
        Assert.Equal((call, false), Wakes.Classify(syscall, api));
    }

    [Fact]
    public void Without_names_nothing_is_guessed()
    {
        Assert.Equal(("?", false), Wakes.Classify("?", "SendMessageW"));  // told apart from rest by no one
        Assert.Equal(((string?)null, false), Wakes.Classify(null, null));  // not in win32u at all
    }

    [Theory]
    [InlineData("WrUserRequest", "for another thread's window")]
    [InlineData("WrResource", "for a lock in the window manager")]
    [InlineData("WrPushLock", "for a lock in the window manager")]
    [InlineData("Executive", "in the kernel (Executive)")]
    public void What_a_window_call_waited_for(string reason, string said)
    {
        Assert.Equal(said, Wakes.WaitedFor(reason));
    }
}
