using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;

namespace WindowsCleaner.App.Views;

public partial class SystemDriverView : UserControl
{
    public SystemDriverView()
    {
        InitializeComponent();
    }

    private void ConfirmDialog_IsVisibleChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (e.NewValue is true)
        {
            Dispatcher.BeginInvoke(DispatcherPriority.Input, () =>
            {
                SystemConfirmCancelButton.Focus();
                Keyboard.Focus(SystemConfirmCancelButton);
            });
        }
    }
}
