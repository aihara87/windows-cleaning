using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;

namespace WindowsCleaner.App.Views;

public partial class CleaningView : UserControl
{
    public CleaningView()
    {
        InitializeComponent();
    }

    private void ConfirmDialog_IsVisibleChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (e.NewValue is true)
        {
            FocusControlAsync(ConfirmCancelButton);
        }
    }

    private void ResultDialog_IsVisibleChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (e.NewValue is true)
        {
            FocusControlAsync(ResultCloseButton);
        }
    }

    private void FocusControlAsync(UIElement target)
    {
        Dispatcher.BeginInvoke(DispatcherPriority.Input, () =>
        {
            target.Focus();
            Keyboard.Focus(target);
        });
    }
}
