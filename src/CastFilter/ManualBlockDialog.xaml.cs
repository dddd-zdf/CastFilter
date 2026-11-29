using System.Windows;
using CastFilter.ViewModels;

namespace CastFilter;

public partial class ManualBlockDialog : Window
{
    private readonly MainViewModel _viewModel;

    public ManualBlockDialog(MainViewModel viewModel)
    {
        _viewModel = viewModel;
        InitializeComponent();
        Loaded += (_, _) => MacTextBox.Focus();
    }

    private void OnInputChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        if (ErrorTextBlock.Visibility == Visibility.Visible)
        {
            ErrorTextBlock.Visibility = Visibility.Collapsed;
        }
    }

    private void OnAddClick(object sender, RoutedEventArgs e)
    {
        var (success, error) = _viewModel.TryAddManualBlock(MacTextBox.Text, LabelTextBox.Text);
        if (!success)
        {
            ErrorTextBlock.Text = error ?? "Invalid MAC address.";
            ErrorTextBlock.Visibility = Visibility.Visible;
            return;
        }

        DialogResult = true;
        Close();
    }
}
