using System.Windows;
using System.Windows.Input;
using WindowsCleaner.App.ViewModels;

namespace WindowsCleaner.App.Views;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;

    public MainWindow(MainViewModel viewModel)
    {
        InitializeComponent();
        _viewModel = viewModel ?? throw new ArgumentNullException(nameof(viewModel));
        DataContext = _viewModel;
    }

    private void Window_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape && _viewModel.HandleEscape())
        {
            e.Handled = true;
        }
    }
}
